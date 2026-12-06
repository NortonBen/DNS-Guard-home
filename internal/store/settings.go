package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
)

// Khóa cấu hình runtime. Chỉ những thứ sửa được qua giao diện nằm ở đây; đường dẫn
// và chuỗi kết nối thuộc về biến môi trường và không sửa được lúc chạy.
const (
	SettingWeights = "scoring.weights"
	// SettingRules là phần luật phân loại do người vận hành thêm vào.
	//
	// Chỉ lưu phần thêm, không lưu bản sao đầy đủ: nhờ vậy bản nâng cấp bổ sung tên
	// miền adtech mới vào danh sách dựng sẵn vẫn có tác dụng thay vì bị một bản chụp
	// cũ trong CSDL đè lên.
	SettingRules       = "scoring.rules"
	SettingSoftAllow   = "protect.soft_allow"
	SettingStagingDays = "lifecycle.staging_days"
	SettingConfirmTTL  = "lifecycle.confirm_ttl_days"
	// SettingHTTPAnalysis bật việc tải trang gốc của domain để phân tích. Đây là
	// quyết định vận hành chứ không phải hạ tầng — người dùng cần bật tắt được mà
	// không phải khởi động lại dịch vụ.
	SettingHTTPAnalysis = "analysis.http_enabled"
	// SettingVTAPIKey giữ khóa API VirusTotal do người quản trị nhập trên giao diện.
	//
	// Khóa nằm trong CSDL ở dạng đọc được. Mã hóa nó bằng một khóa cũng nằm trên cùng
	// máy đó chỉ tạo cảm giác an toàn: ai đọc được file CSDL thì cũng đọc được khóa
	// giải mã. Lớp bảo vệ thật là quyền truy cập file và việc API không bao giờ trả
	// khóa ra ngoài.
	SettingVTAPIKey = "analysis.vt_api_key"
	// SettingPublishSink là địa chỉ IP mọi domain bị chặn trỏ về trong file hosts.
	//
	// 0.0.0.0 làm kết nối hỏng ngay lập tức; 127.0.0.1 làm nó quay về chính máy đang
	// truy vấn và chờ tới khi hết thời gian nếu máy đó không có gì lắng nghe. Khác
	// biệt đó thấy rõ trên thiết bị di động, nên phải chọn được.
	SettingPublishSink = "publish.sink_address"

	// Cấu hình nhà cung cấp model ngôn ngữ.
	//
	// Nằm ở CSDL chính chứ không ở CSDL nhật ký AI, cùng chỗ với khóa VirusTotal:
	// đây là cấu hình vận hành cùng loại, và người vận hành chỉ nên có một nơi để
	// tìm khi đổi khóa. CSDL nhật ký AI giữ dữ liệu vận hành — lượt gọi, kết luận,
	// skill, máy chủ MCP — chứ không giữ khóa.
	//
	// Khóa nằm ở dạng đọc được, cùng lý do với khóa VirusTotal: mã hóa nó bằng một
	// khóa cũng nằm trên cùng máy chỉ tạo cảm giác an toàn.
	SettingAIEnabled   = "ai.enabled"
	SettingAIBaseURL   = "ai.base_url"
	SettingAIModel     = "ai.model"
	SettingAIAPIKey    = "ai.api_key"
	SettingAIBatchSize = "ai.batch_size"

	// SettingAuthDisabled tắt yêu cầu đăng nhập. Bật lên thì mọi request vào giao
	// diện và API được coi là của quản trị viên.
	//
	// Nằm ở đây chứ không chỉ ở biến môi trường vì đó là lựa chọn vận hành người dùng
	// đổi ý thường xuyên — mở cho cả nhà dùng hôm nay, đóng lại khi mạng có khách — và
	// phải khởi động lại dịch vụ chỉ để bật tắt nó là cái giá vô lý.
	SettingAuthDisabled = "auth.disabled"
	// SettingOpenCSRF giữ CSRF token của chế độ không cần đăng nhập.
	//
	// Nằm trong CSDL chứ không chỉ trong bộ nhớ tiến trình để nó sống qua lần khởi
	// động lại: một tab đang mở giữ token trong bộ nhớ, nên token mới sau mỗi lần
	// restart sẽ làm mọi thao tác trên tab đó trả 403 cho tới khi tải lại trang.
	//
	// Nó không phải bí mật: ở chế độ này mọi máy trong mạng đều đọc được nó từ
	// GET /auth/me. Việc nó làm là chặn một trang web lạ — trang đó không đọc được
	// phản hồi của máy chủ này nên không lấy được token.
	SettingOpenCSRF = "auth.open_csrf"
)

// GetSetting đọc một giá trị cấu hình vào dest. Trả về false nếu chưa được đặt.
func (s *Store) GetSetting(ctx context.Context, key string, dest any) (bool, error) {
	var raw string
	err := s.r.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&raw)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read setting %q: %w", key, err)
	}
	if err := json.Unmarshal([]byte(raw), dest); err != nil {
		return false, fmt.Errorf("decode setting %q: %w", key, err)
	}
	return true, nil
}

// SetSetting ghi một giá trị cấu hình.
func (s *Store) SetSetting(ctx context.Context, key string, value any, actor string) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode setting %q: %w", key, err)
	}
	_, err = s.w.ExecContext(ctx, `
		INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value,
		                                updated_at = excluded.updated_at,
		                                updated_by = excluded.updated_by`,
		key, string(raw), Now(), actor)
	if err != nil {
		return fmt.Errorf("write setting %q: %w", key, err)
	}
	return nil
}

// SoftAllowList trả về danh sách bảo vệ mềm do người dùng quản lý. Khác với danh
// sách cứng trong code, danh sách này sửa được qua giao diện.
func (s *Store) SoftAllowList(ctx context.Context) ([]string, error) {
	var list []string
	if _, err := s.GetSetting(ctx, SettingSoftAllow, &list); err != nil {
		return nil, err
	}
	return list, nil
}
