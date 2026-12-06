package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/benji/dnsguard/internal/auth"
	"github.com/benji/dnsguard/internal/store"
)

// authDisabled cho biết có đang bỏ qua bước đăng nhập không.
//
// Giá trị trong bảng settings thắng biến môi trường, giống công tắc phân tích HTTP:
// biến môi trường chỉ quyết định trạng thái của một máy chủ chưa ai cấu hình.
func (s *Server) authDisabled(ctx context.Context) bool {
	var v bool
	if ok, err := s.store.GetSetting(ctx, store.SettingAuthDisabled, &v); err == nil && ok {
		return v
	}
	return s.cfg.AuthDisabled
}

// openSession dựng phiên cho chế độ không cần đăng nhập.
//
// Đứng tên tài khoản quản trị đầu tiên thay vì một danh tính bịa ra: nhật ký quyết
// định tham chiếu users(id) bằng khóa ngoại, nên không có cách nào ghi lại một thao
// tác dưới tên "không ai".
func (s *Server) openSession(ctx context.Context) (store.Session, error) {
	u, err := s.store.FirstAdmin(ctx)
	if err != nil {
		return store.Session{}, err
	}
	return store.Session{
		UserID:    u.ID,
		Username:  u.Username,
		Role:      store.RoleAdmin,
		CSRFToken: s.openCSRFToken(ctx),
		// ExpiresAt để rỗng: không có phiên nào trong CSDL để mà hết hạn, và lớp HTTP
		// không đọc trường này ở đâu cả.
	}, nil
}

// openCSRFToken trả về CSRF token của chế độ không cần đăng nhập, sinh và lưu lại
// nếu CSDL chưa có.
func (s *Server) openCSRFToken(ctx context.Context) string {
	s.openMu.Lock()
	defer s.openMu.Unlock()

	if s.openCSRF != "" {
		return s.openCSRF
	}

	var stored string
	if ok, err := s.store.GetSetting(ctx, store.SettingOpenCSRF, &stored); err == nil && ok && stored != "" {
		s.openCSRF = stored
		return stored
	}

	token := newOpenCSRF()
	if err := s.store.SetSetting(ctx, store.SettingOpenCSRF, token, "system"); err != nil {
		// Không ghi được thì vẫn dùng token trong bộ nhớ: nó đúng cho lần chạy này,
		// chỉ mất tính bền qua lần khởi động lại.
		s.log.Error("không lưu được CSRF token của chế độ mở", "err", err)
	}
	s.openCSRF = token
	return token
}

// newOpenCSRF sinh token CSRF cho chế độ không cần đăng nhập.
func newOpenCSRF() string {
	buf := make([]byte, 32)
	// rand.Read không trả về lỗi: từ Go 1.24 nó tự panic nếu nguồn ngẫu nhiên của hệ
	// điều hành hỏng, và đó là tình huống không có cách xử lý nào tốt hơn.
	rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// handleLogin xác thực và đặt cookie phiên.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	// Độ trễ cố định bất kể kết quả: nếu không, thời gian phản hồi sẽ tiết lộ tài
	// khoản nào tồn tại. Đặt mốc ngay từ đầu để cả nhánh thành công lẫn thất bại
	// cùng chờ tới cùng một thời điểm.
	deadline := time.After(500 * time.Millisecond)
	defer func() { <-deadline }()

	ip := clientIP(r)
	if !s.logins.allow(ip) {
		writeError(w, http.StatusTooManyRequests, CodeRateLimited,
			"Quá nhiều lần đăng nhập sai, thử lại sau 15 phút", nil)
		return
	}

	var req loginRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, CodeInvalidInput, "Dữ liệu không hợp lệ", nil)
		return
	}

	user, token, csrf, expiresAt, err := s.auth.Login(
		r.Context(), req.Username, req.Password, r.UserAgent(), ip)
	if err != nil {
		s.logins.record(ip)
		fail(w, s.log, err)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Expires:  expiresAt,
		// Không đặt Secure: hệ thống chạy trong LAN qua HTTP, và cookie có cờ Secure
		// sẽ không bao giờ được gửi đi. Ai cần truy cập từ xa thì đi qua VPN.
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"user":       user,
		"csrf_token": csrf,
		"expires_at": expiresAt.UTC().Format(time.RFC3339),
	})
}

// handleLogout hủy phiên.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		if err := s.auth.Logout(r.Context(), cookie.Value); err != nil {
			fail(w, s.log, err)
			return
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", HttpOnly: true, MaxAge: -1,
	})
	w.WriteHeader(http.StatusNoContent)
}

// handleMe trả về người dùng hiện tại và CSRF token.
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	sess, ok := sessionFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, CodeUnauthenticated, "Cần đăng nhập", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id": sess.UserID, "username": sess.Username, "role": sess.Role,
		},
		"csrf_token": sess.CSRFToken,
		// Giao diện cần biết để ẩn nút Đăng xuất và bỏ qua trang đăng nhập: ở chế độ
		// này không có phiên nào để thoát ra khỏi.
		"auth_disabled": s.authDisabled(r.Context()),
	})
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// handleChangePassword đổi mật khẩu của chính người đang đăng nhập.
//
// Không giới hạn theo vai trò: tài khoản chỉ đọc cũng phải tự đổi được mật khẩu của
// mình, nếu không thì mật khẩu do quản trị viên đặt sẽ nằm nguyên đó mãi mãi.
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	sess, ok := sessionFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, CodeUnauthenticated, "Cần đăng nhập", nil)
		return
	}

	// Dùng chung bộ đếm với đăng nhập: kẻ đã cướp được cookie phiên vẫn phải đoán mật
	// khẩu hiện tại mới đổi được, và đó đúng là cùng một trò dò mật khẩu từ một IP.
	ip := clientIP(r)
	if !s.logins.allow(ip) {
		writeError(w, http.StatusTooManyRequests, CodeRateLimited,
			"Quá nhiều lần thử sai, thử lại sau 15 phút", nil)
		return
	}

	var req changePasswordRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, CodeInvalidInput, "Dữ liệu không hợp lệ", nil)
		return
	}

	// Phiên hiện tại được giữ lại qua băm token của chính cookie đang gửi kèm. Ở chế
	// độ không cần đăng nhập thì không có cookie nào: băm rỗng không khớp phiên nào,
	// nên mọi phiên thật còn sót lại đều bị hủy — đúng điều cần xảy ra khi mật khẩu
	// vừa đổi.
	keepTokenHash := ""
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		keepTokenHash = auth.HashToken(cookie.Value)
	} else if !s.authDisabled(r.Context()) {
		writeError(w, http.StatusUnauthorized, CodeUnauthenticated, "Cần đăng nhập", nil)
		return
	}

	revoked, err := s.auth.ChangePassword(
		r.Context(), sess.UserID, req.CurrentPassword, req.NewPassword, keepTokenHash)
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		s.logins.record(ip)
		// 400 chứ không phải 401: giao diện coi mọi 401 là phiên hết hạn và đá người
		// dùng về trang đăng nhập, nên gõ nhầm mật khẩu cũ sẽ làm mất luôn phiên.
		writeError(w, http.StatusBadRequest, CodeInvalidPassword, "Mật khẩu hiện tại không đúng", nil)
		return

	case errors.Is(err, auth.ErrWeakPassword):
		writeError(w, http.StatusBadRequest, CodePasswordPolicy,
			fmt.Sprintf("Mật khẩu mới phải có ít nhất %d ký tự", auth.MinPasswordLen),
			map[string]any{"min_length": auth.MinPasswordLen})
		return

	case errors.Is(err, auth.ErrSamePassword):
		writeError(w, http.StatusBadRequest, CodePasswordPolicy,
			"Mật khẩu mới phải khác mật khẩu hiện tại", nil)
		return

	case err != nil:
		fail(w, s.log, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"revoked_sessions": revoked})
}
