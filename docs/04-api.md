# 04 — Đặc tả API

Base URL: `/api/v1`. Toàn bộ request và response dùng `application/json` trừ endpoint
xuất bản.

## 1. Quy ước chung

### Xác thực

Cookie phiên `dnsguard_session`, `HttpOnly`, `SameSite=Lax`. Mọi endpoint trừ
`/auth/login`, `/health` và `/lists/*` đều yêu cầu phiên hợp lệ.

Request thay đổi trạng thái (POST, PATCH, DELETE) phải kèm header `X-CSRF-Token` lấy
từ `GET /auth/me`.

Khi chế độ **không cần đăng nhập** đang bật (xem `PUT /settings/auth`), lớp xác thực
dựng phiên tại chỗ từ tài khoản quản trị đầu tiên thay vì đọc cookie: mọi request đi
qua như một quản trị viên, và `GET /auth/me` trả thêm `auth_disabled: true`. Lớp CSRF
**không** tắt theo — token vẫn phải lấy từ `GET /auth/me` và vẫn phải đúng.

### Định dạng lỗi

Mọi lỗi trả về cùng cấu trúc:

```json
{
  "error": {
    "code": "domain_protected",
    "message": "Domain nằm trong danh sách bảo vệ và không thể chặn",
    "details": { "domain": "vnpayment.vn", "rule": "hard_allow" }
  }
}
```

| HTTP | `code` tiêu biểu | Khi nào |
|---|---|---|
| 400 | `invalid_input`, `invalid_domain`, `invalid_password`, `password_policy` | Đầu vào sai định dạng |
| 401 | `unauthenticated` | Thiếu phiên hoặc phiên hết hạn |
| 403 | `forbidden`, `domain_protected` | Không đủ quyền, hoặc vi phạm quy tắc nghiệp vụ |
| 404 | `not_found` | Không tìm thấy tài nguyên |
| 409 | `conflict`, `already_exists` | Xung đột trạng thái |
| 422 | `validation_failed` | Hợp lệ về cú pháp nhưng sai nghiệp vụ |
| 429 | `rate_limited` | Vượt giới hạn |
| 500 | `internal` | Lỗi máy chủ, đã ghi log kèm trace id |

Response lỗi 500 kèm `details.trace_id` để đối chiếu với log.

### Phân trang

Con trỏ, không phải offset — bảng domain lớn và offset lớn rất chậm.

```
GET /api/v1/domains?limit=50&cursor=eyJzIjo1LjUsImkiOjEyMzR9
```

```json
{
  "items": [ ... ],
  "next_cursor": "eyJzIjo0LjIsImkiOjU2Nzh9",
  "has_more": true
}
```

`limit` mặc định 50, tối đa 200. Con trỏ là base64 của `{sort_key, id}`, đục với client.

### Sắp xếp và lọc

```
?sort=score:desc,last_seen:desc
?status=staging,new
?category=ads,tracking
?q=doubleclick
?min_score=5.0
?seen_after=2026-09-01T00:00:00Z
```

Nhiều giá trị cho một tham số ngăn bằng dấu phẩy, hiểu là OR. Nhiều tham số khác nhau
hiểu là AND.

---

## 2. Xác thực

### `POST /auth/login`

```json
{ "username": "admin", "password": "..." }
```

**200**
```json
{
  "user": { "id": 1, "username": "admin", "role": "admin" },
  "csrf_token": "…",
  "expires_at": "2026-09-14T10:00:00Z"
}
```

**401** `invalid_credentials`. Trả về sau độ trễ cố định 500 ms bất kể lý do, để không
lộ tài khoản nào tồn tại.

Giới hạn: 5 lần thất bại / IP / 15 phút.

### `POST /auth/logout` → **204**

### `GET /auth/me`

```json
{
  "user": { "id": 1, "username": "admin", "role": "admin" },
  "csrf_token": "…"
}
```

### `POST /auth/password`

Đổi mật khẩu của chính người đang đăng nhập. Mọi vai trò đều gọi được, kể cả
`viewer`: nếu chỉ admin đổi được thì mật khẩu do admin đặt sẽ nằm nguyên đó mãi mãi.

```json
{ "current_password": "…", "new_password": "…" }
```

**200**
```json
{ "revoked_sessions": 2 }
```

Đổi thành công sẽ hủy mọi phiên khác của tài khoản đó và giữ lại phiên đang gọi;
`revoked_sessions` là số phiên vừa bị đăng xuất.

**400** `invalid_password` khi mật khẩu hiện tại sai — **không** dùng 401, vì giao
diện coi mọi 401 là phiên hết hạn và sẽ đá người dùng ra chỉ vì gõ nhầm.

**400** `password_policy` khi mật khẩu mới ngắn hơn 12 ký tự (đếm theo ký tự, không
theo byte) hoặc trùng mật khẩu hiện tại. Trường hợp quá ngắn kèm
`details.min_length`.

Giới hạn: dùng chung bộ đếm với `/auth/login` — 5 lần thất bại / IP / 15 phút.

---

## 3. Domain

### `GET /domains`

Danh sách có lọc và phân trang. Tham số như §1.

```json
{
  "items": [
    {
      "id": 4821,
      "name": "metrics.trangweb.vn",
      "etld1": "trangweb.vn",
      "status": "staging",
      "origin": "discovered",
      "category": { "key": "tracking", "label_vi": "Theo dõi" },
      "score": 7.5,
      "confidence": 0.82,
      "is_manual": false,
      "query_count": 1284,
      "client_count": 7,
      "first_seen": "2026-08-28T03:12:00Z",
      "last_seen": "2026-09-07T09:41:00Z",
      "signals": [
        { "kind": "cname_adtech", "weight": 6.0, "detail": { "cname": "x.eulerian.net" } },
        { "kind": "third_party",  "weight": 2.5, "detail": { "ratio": 0.91 } }
      ]
    }
  ],
  "next_cursor": "…",
  "has_more": true
}
```

`signals` trả kèm trong danh sách vì màn hình Triage cần hiển thị ngay, và số lượng
tín hiệu mỗi domain luôn nhỏ (dưới 10).

### `GET /domains/:id`

Chi tiết đầy đủ cho US-2. Đây là endpoint nặng nhất, có ngân sách 500 ms.

```json
{
  "domain": { /* như trên */ },
  "facts": {
    "dns": {
      "cname_chain": ["metrics.trangweb.vn", "cdn.eulerian.net", "x.eulerian.net"],
      "a": ["185.11.22.33"],
      "fetched_at": "2026-09-07T04:00:00Z"
    },
    "asn": { "asn": 62597, "org": "Adform", "country": "DK" },
    "cert": { "issuer": "Let's Encrypt", "sans": ["*.eulerian.net"], "not_after": "2026-11-01" },
    "rdap": { "registered_at": "2019-04-12", "registrar": "Gandi", "age_days": 2704 },
    "rank": { "tranco": null }
  },
  "public_lists": [
    { "source_id": 1, "name": "Hagezi Pro", "present": true }
  ],
  "siblings": [
    { "id": 4822, "name": "cdn.trangweb.vn", "query_count": 4021, "status": "allowed" }
  ],
  "history": [
    {
      "action": "stage",
      "actor_label": "system",
      "reason": "score 7.5 ≥ threshold 5.5",
      "created_at": "2026-08-30T03:30:00Z"
    }
  ],
  "ips": [
    {
      "ip": "185.11.22.33", "first_seen": "2026-09-01T10:02:11Z",
      "last_seen": "2026-09-07T22:41:03Z", "hits": 812, "ttl": 60,
      "asn": 62597, "country": "DK", "org": "Adform"
    }
  ]
}
```

`siblings` là subdomain cùng `etld1` đã thấy trong mạng, giới hạn 50 dòng đầu theo
lưu lượng.

`ips` là địa chỉ **quan sát được trên dây** từ bản ghi trả lời DNS, giới hạn 50 dòng
mới nhất. Đừng nhầm với `facts.asn`: chỗ đó là kết quả DNSGuard tự phân giải lúc làm
giàu, còn đây là câu trả lời thiết bị trong mạng thật sự nhận được. Hai chỗ lệch nhau
là bình thường với CDN, và chính khoảng lệch đó mới đáng chú ý.

`country` rỗng nghĩa là đã tra mà bảng ip2asn không có dải chứa địa chỉ này; trường
vắng mặt nghĩa là chưa tra.

### `GET /domains/:id/graph`

Đồ thị quan hệ (FR-5.4). Tách riêng khỏi `GET /domains/:id` vì tốn kém và không phải
lúc nào cũng cần.

```
?depth=1&kinds=cname_to,same_asn,same_cert,co_occurs&min_strength=0.3&limit=60
```

```json
{
  "nodes": [
    { "id": 4821, "name": "metrics.trangweb.vn", "status": "staging", "category": "tracking", "root": true },
    { "id": 9012, "name": "x.eulerian.net",      "status": "blocked", "category": "tracking" }
  ],
  "edges": [
    { "from": 4821, "to": 9012, "kind": "cname_to", "strength": 1.0 }
  ],
  "truncated": false
}
```

`depth` tối đa 2. `truncated` bằng `true` khi số nút vượt `limit` — UI phải hiển thị
điều này chứ không im lặng cắt bớt.

### `GET /domains/:id/timeline`

```
?from=2026-09-01T00:00:00Z&to=2026-09-07T00:00:00Z&bucket=hour
```

```json
{
  "buckets": [
    { "t": "2026-09-07T08:00:00Z", "queries": 42, "clients": 3 }
  ],
  "by_client": [
    { "client_ip": "192.168.88.20", "queries": 890 }
  ]
}
```

Chỉ vai trò `admin` thấy `by_client` (NFR bảo mật, US-6).

### `GET /investigate/ip?addr=185.11.22.33`

Điều tra ngược từ một địa chỉ: thao tác mở đầu khi vụ việc bắt đầu bằng một IP trong
cảnh báo chứ không phải một tên miền.

```json
{
  "ip": "185.11.22.33",
  "domains": [
    {
      "domain_id": 4821, "name": "x.eulerian.net", "status": "blocked",
      "first_seen": "2026-09-01T10:02:11Z", "last_seen": "2026-09-07T22:41:03Z",
      "hits": 812
    }
  ],
  "accesses": [
    { "client": "192.168.88.20", "domain": "x.eulerian.net",
      "occurred_at": "2026-09-07T22:40:58Z" }
  ]
}
```

Địa chỉ đi qua tham số truy vấn chứ không phải đoạn đường dẫn, vì địa chỉ IPv6 chứa
dấu hai chấm. Giá trị được chuẩn hoá trước khi tra, nên mọi cách viết của cùng một
địa chỉ IPv6 đều ra cùng kết quả. Địa chỉ không hợp lệ trả **400**.

`accesses` chỉ gồm truy vấn rơi vào khoảng `[first_seen, last_seen]` của ánh xạ —
ngoài khoảng đó, cùng tên ấy có thể đã trỏ đi nơi khác. Mỗi phần giới hạn 200 dòng.

**Giới hạn phải đọc kỹ.** Kết quả trả lời câu *"thiết bị nào đã phân giải một tên trỏ
tới địa chỉ này, lúc mấy giờ"*. Nó **không** chứng minh có kết nối thật tới địa chỉ
đó: luồng mirror chỉ mang DNS (`filter-port=53`), nên phần kết nối nằm ngoài tầm quan
sát. Client dùng DoH/DoT không xuất hiện ở đây chút nào.

### `GET /forensics/export?from=…&to=…`

Đóng gói log điều tra của một khoảng thời gian thành file `.zip`. Hai mốc thời gian
là RFC3339 và bắt buộc; khoảng tối đa **400 ngày**.

```
queries.ndjson       mỗi dòng: {client, domain, qtype, at}
resolutions.ndjson   mỗi dòng: {domain, ip, first_seen, last_seen, hits, ttl, asn, country, org,
                                 threat, threat_source}
manifest.json        siêu dữ liệu vụ việc + sha256 của từng file
```

```json
{
  "tool": "DNSGuard", "version": "1.0.0",
  "generated_at": "2026-09-07T17:36:19Z", "generated_by": "admin",
  "from": "2026-09-06T17:36:19Z", "to": "2026-09-07T18:36:19Z",
  "files": [
    { "name": "queries.ndjson", "sha256": "a5ccc336…", "bytes": 1395, "rows": 15 }
  ],
  "limitations": ["…"]
}
```

`limitations` đi **cùng dữ liệu** chứ không nằm trong tài liệu riêng: người mở hồ sơ
này sáu tháng sau sẽ không có tài liệu nào trong tay, và một hồ sơ không nói rõ nó
*không* chứng minh điều gì là một hồ sơ dễ bị đọc sai.

Hồ sơ được sinh theo luồng, và băm tính **trong lúc ghi**, nên `manifest.json` luôn là
file cuối cùng trong zip. Đó cũng là lý do hỏng giữa chừng vẫn an toàn: không có mục
lục trung tâm hợp lệ, mọi công cụ giải nén đều báo hỏng thay vì đưa ra một hồ sơ thiếu
dữ liệu mà trông như đầy đủ.

Tham số sai trả **400**; khoảng không hợp lệ hoặc quá rộng trả **422**.

### `POST /domains/:id/decision`

Thay đổi trạng thái. Đây là endpoint quan trọng nhất của hệ thống.

```json
{
  "action": "block",
  "reason": "Adform tracker, xác nhận qua CNAME",
  "category": "tracking"
}
```

**200** trả về domain sau khi cập nhật.

Quy tắc:

- Ghi một dòng `decisions` kèm `snapshot` trạng thái hiện tại
- Đặt `is_manual = true` — từ đây job `classify` bỏ qua domain này
- Đánh dấu cần xuất bản lại
- `action: "block"` trên domain trong danh sách bảo vệ → **403** `domain_protected`
- `category` chỉ bắt buộc với `action` là `block` hoặc `recategorize`

### `POST /domains/bulk-decision`

```json
{
  "domain_ids": [4821, 4822, 9012],
  "action": "block",
  "reason": "Cụm Adform, chặn từ trang chi tiết"
}
```

**200**
```json
{
  "applied": 2,
  "skipped": [
    { "id": 4822, "code": "domain_protected", "message": "…" }
  ]
}
```

Không phải all-or-nothing: áp dụng được cái nào thì áp dụng, báo lại cái nào bỏ qua.
Mỗi domain vẫn có một dòng nhật ký riêng.

Tối đa 500 domain một lần.

### `POST /domains`

Thêm thủ công (FR-6.1).

```json
{
  "names": ["ads.example.com", "*.tracker.io"],
  "category": "ads",
  "reason": "Từ diễn đàn X",
  "status": "blocked",
  "dry_run": false
}
```

Với `dry_run: true`, không ghi gì, chỉ trả về kết quả phân tích — đây là cách UI dựng
bảng xem trước ở US-4.

```json
{
  "results": [
    { "name": "ads.example.com", "action": "created", "id": 10233 },
    { "name": "*.tracker.io",    "action": "created", "id": 10234, "matches_known": 12 },
    { "name": "google.com",      "action": "rejected", "code": "high_rank",
      "message": "Tranco #1, cần xác nhận thêm" },
    { "name": "bad domain",      "action": "rejected", "code": "invalid_domain" },
    { "name": "ads.example.com", "action": "duplicate", "id": 10233 }
  ],
  "summary": { "created": 2, "duplicate": 1, "rejected": 2 }
}
```

Để chặn domain có thứ hạng Tranco cao, phải gửi lại kèm `"force": true`. Bắt buộc phải
có `reason` khi `force`.

### `GET /domains/lookup?name=...`

Endpoint tra cứu cho vai trò `viewer` (US-6). Không lộ thông tin nội bộ.

```json
{
  "name": "ads.example.com",
  "blocked": true,
  "category": { "key": "ads", "label_vi": "Quảng cáo" }
}
```

### `POST /unblock-requests`

`viewer` gửi yêu cầu mở chặn.

```json
{ "domain": "ads.example.com", "note": "Trang đặt vé không thanh toán được" }
```

**201**. Tạo một mục chờ, hiện trong dashboard của admin.

---

## 4. Phân loại

### `GET /categories`

```json
{
  "items": [
    {
      "id": 1, "key": "ads", "label_vi": "Quảng cáo", "label_en": "Ads",
      "color": "#B24A16", "enabled": true,
      "score_threshold": 5.5, "publish_path": "ads.txt",
      "domain_count": 182043
    }
  ]
}
```

### `PATCH /categories/:id`

Sửa `enabled`, `score_threshold`, `label_*`, `color`. Không sửa được `key`.

Đổi `score_threshold` **không** tự chạy lại chấm điểm — phải gọi endpoint bên dưới.

---

## 5. Chấm điểm

### `GET /scoring/weights`

```json
{
  "weights": [
    { "kind": "cname_adtech", "weight": 6.0, "label_vi": "CNAME tới hạ tầng adtech" },
    { "kind": "asn_adtech",   "weight": 4.0, "label_vi": "ASN thuần adtech" }
  ],
  "updated_at": "2026-09-01T00:00:00Z",
  "updated_by": "admin"
}
```

### `PUT /scoring/weights`

```json
{
  "weights": [{ "kind": "cname_adtech", "weight": 6.5 }],
  "dry_run": true
}
```

Với `dry_run: true` (FR-3.6), tính lại điểm trong bộ nhớ và trả về tác động, không ghi:

```json
{
  "impact": {
    "would_block":   { "count": 47, "sample": ["a.example.com", "b.example.com"] },
    "would_unblock": { "count": 3,  "sample": ["c.example.com"] },
    "unchanged": 198234
  }
}
```

UI **phải** hiển thị màn hình này trước khi cho phép lưu. Đổi trọng số mà không xem
tác động là cách nhanh nhất để chặn nhầm hàng loạt.

### `GET /scoring/rules`

Luật phân loại do người vận hành tự đặt, kèm số lượng mục dựng sẵn để giao diện đối
chiếu ("67 tên miền sẵn có, bạn thêm 3").

```json
{
  "custom": {
    "adtech_domains": {"quangcaoabc.vn": "ads"},
    "adtech_asns": {"131429": {"org": "…", "category": "ads"}},
    "shared_cdn": ["cdn-noi-bo.vn"],
    "keywords": {"ads": ["quangcao"]},
    "thresholds": {"spread_high_min": 40, "…": 0}
  },
  "builtin_counts": {"adtech_domains": 67, "adtech_asns": 13,
                     "shared_cdn": 19, "keywords": 30, "neutral_asns": 13},
  "default_thresholds": {"…": 0}
}
```

### `PUT /scoring/rules`

Nhận cùng cấu trúc như `custom` ở trên, cộng `dry_run`. Cùng luồng bắt buộc như đổi
trọng số: `dry_run: true` trả về bảng tác động, `dry_run: false` mới lưu và xếp hàng
chấm điểm lại toàn bộ.

Ở đây bảng xem trước quan trọng hơn cả trường hợp trọng số: `cname_adtech` mang **+6,0**
trong khi ngưỡng `ads` là **5,5**, nghĩa là một tên miền thêm nhầm đủ để chặn một domain
mà không cần bằng chứng nào khác.

**Chỉ thêm, không bớt.** Luật lưu ở đây gộp *lên trên* danh sách dựng sẵn chứ không thay
thế nó. Nhờ vậy bản nâng cấp bổ sung tên miền adtech mới vẫn có tác dụng, và không ai
xóa nhầm được lớp bảo vệ dựng sẵn.

Kiểm tra đầu vào từ chối, kèm lý do đọc được cho **từng mục** thay vì một câu chung:

| Từ chối | Vì sao |
|---|---|
| ASN nằm trong danh sách trung tính | Google chứa cả doubleclick lẫn google.com; đánh dấu adtech là chặn nửa Internet |
| Tên miền trong danh sách bảo vệ cứng | Danh sách đó chỉ sửa được qua pull request |
| Tên miền trùng hậu tố CDN dùng chung | Chặn theo tên miền sẽ chặn nhầm hàng loạt trang không liên quan |
| Từ khóa dưới 3 ký tự | Khớp theo chuỗi con, nên "ad" bắt luôn `download.microsoft.com` |
| Ngưỡng ngoài khoảng hợp lệ | Đặt sai không báo lỗi mà chỉ âm thầm làm bộ phân loại sai |

```json
{"error": {"code": "validation_failed", "message": "Có mục không hợp lệ",
  "details": {"rejected": [
    {"field": "adtech_asns", "value": "15169",
     "reason": "ASN Google chứa lẫn hạ tầng thường, đánh dấu adtech sẽ chặn nhầm hàng loạt"}
  ]}}}
```

Danh sách ASN trung tính và danh sách bảo vệ cứng **không** sửa được qua API. Chúng là
lớp bảo vệ cuối, và một ô nhập trên giao diện không phải chỗ để gỡ chúng.

### `POST /scoring/rescore`

Chạy lại chấm điểm toàn bộ. Trả **202** kèm `job_id`, theo dõi qua `/jobs/:id`.

Domain có `is_manual = true` không bị ảnh hưởng.

---

## 6. Nguồn ngoài

### `GET /sources` · `POST /sources` · `PATCH /sources/:id` · `DELETE /sources/:id`

```json
{
  "id": 1,
  "name": "Hagezi Pro",
  "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/pro.txt",
  "format": "hosts",
  "category": "ads",
  "enabled": true,
  "sync_interval": "24h",
  "last_sync_at": "2026-09-07T03:00:00Z",
  "last_status": "ok",
  "entry_count": 182043,
  "prev_count": 181902
}
```

### `POST /sources/:id/sync`

Đồng bộ ngay. **202** kèm `job_id`.

### `GET /sources/overlap`

Phân tích chồng lấn (FR-7.3).

```json
{
  "sources": [{ "id": 1, "name": "Hagezi Pro", "total": 182043 }],
  "pairs": [
    { "a": 1, "b": 2, "shared": 94021, "jaccard": 0.41 }
  ],
  "unique": [
    { "source_id": 1, "only_here": 61304 }
  ]
}
```

### `GET /sources/registry` — *chưa cài đặt*

Danh mục nguồn có sẵn nạp từ AdGuard HostlistsRegistry (FR-7.2, ưu tiên P1). Hiện tại
người dùng nhập URL nguồn trực tiếp. Xem [08](08-roadmap.md).

---

## 7. Xuất bản

### `GET /snapshots?category=ads&limit=30`

```json
{
  "items": [
    {
      "id": 812, "category": "ads", "entry_count": 182451,
      "checksum": "sha256:9f2c…", "published_at": "2026-09-07T03:35:00Z",
      "published_by": "system"
    }
  ]
}
```

### `GET /snapshots/:a/diff/:b`

```json
{
  "added":   { "count": 149, "sample": ["new1.example.com"] },
  "removed": { "count": 8,   "sample": ["old1.example.com"] }
}
```

`sample` giới hạn 100 dòng; tải đầy đủ qua `?full=true` trả về text/plain.

### `POST /publish`

Xuất bản ngay, không đợi lịch (US-3).

```json
{ "categories": ["ads", "tracking"] }
```

**202** kèm `job_id`. Bỏ trống `categories` nghĩa là tất cả.

Nếu vi phạm ngưỡng sụt giảm (FR-8.7), job thất bại với `code: "publish_blocked"` và
giữ nguyên file cũ.

### `POST /snapshots/:id/rollback`

Ghi lại file từ `snapshot_entries` của bản đó. Tạo một snapshot mới với
`published_by = "<user> (rollback từ #812)"` — không xóa lịch sử.

### Hai danh sách tổng hợp

| File | Chứa gì |
|---|---|
| `all.txt` | Domain đang chặn thuộc các phân loại **đang bật xuất bản** |
| `blocked.txt` | **Mọi** domain đang chặn, không lọc theo phân loại |

`blocked.txt` là lưới an toàn. Truy vấn xuất bản theo phân loại lọc cả `status='blocked'`
lẫn `categories.enabled = 1`, và nó INNER JOIN sang bảng phân loại — nên một domain
chặn thủ công rơi vào phân loại đã tắt xuất bản, hoặc chưa có phân loại nào, sẽ không
nằm trong bất kỳ file nào kể cả `all.txt`. Giao diện vẫn ghi "đã chặn" trong khi router
không bao giờ thấy nó.

Cả hai lưu snapshot với `category_id` NULL, nên lịch sử của chúng phân biệt theo
`file_path`; nếu không, lớp bảo vệ sụt giảm sẽ so nhầm bảng.

`GET /domains/:id` trả về `published_files` — tên các file thật sự chứa domain đó.
Rỗng khi domain đang chặn nghĩa là quyết định chặn chưa tới được router nào.

### Endpoint file — **không cần xác thực**

```
GET /lists/ads.txt
GET /lists/tracking.txt
GET /lists/all.txt
```

```
# DNSGuard — ads
# 182451 domain · sha256:9f2c… · 2026-09-07T03:35:00Z
0.0.0.0 ads.example.com
0.0.0.0 doubleclick.net
```

Header: `ETag`, `Last-Modified`, `Cache-Control: no-cache`, `Content-Type: text/plain`.
Hỗ trợ `If-None-Match` trả **304**.

Không xác thực vì MikroTik không gửi credential tiện lợi. Bù lại bằng giới hạn theo
dải IP nguồn, cấu hình qua `DNSGUARD_LISTS_ALLOW_CIDR`.

---

## 8. Vận hành

### `GET /stats/overview`

```
?from=2026-09-06T00:00:00Z&to=2026-09-07T00:00:00Z
```

```json
{
  "total_queries": 198432,
  "blocked_queries": 41203,
  "blocked_ratio": 0.208,
  "unique_domains": 14203,
  "unique_clients": 47,
  "pending_review": 23,
  "unblock_requests": 2,
  "by_category": [{ "key": "ads", "queries": 28104 }],
  "timeseries": [{ "t": "2026-09-06T08:00:00Z", "queries": 8102, "blocked": 1704 }]
}
```

### `GET /stats/top`

```
?dimension=domain|client|blocked&limit=20&from=…&to=…
```

### `GET /stats/resources`

Mức tiêu thụ RAM và CPU của chính tiến trình DNSGuard.

```
?from=…&to=…      RFC3339; mặc định 12 giờ gần nhất, xa nhất 30 ngày
```

Độ rộng khoảng gộp do máy chủ chọn theo khoảng xem, không nhận từ client: mục tiêu là
giữ số điểm dưới bảy trăm ở mọi khoảng, và ba mươi ngày ở nhịp mười giây là 260 nghìn
mẫu. Client tự chọn thì một truy vấn có thể kéo về cả bảng.

```json
{
  "from": "2026-09-07T02:00:00Z",
  "to": "2026-09-07T14:00:00Z",
  "bucket_seconds": 60,
  "sample_seconds": 10,
  "summary": {
    "samples": 4320, "cpu_avg": 0.5, "cpu_max": 7.2,
    "rss_avg": 123598681, "rss_max": 153463080,
    "oldest_at": "2026-09-07T02:00:03Z", "retain_days": 30
  },
  "points": [
    {"t": "2026-09-07T02:00:00Z", "cpu_avg": 0.4, "cpu_max": 1.9,
     "rss_avg": 120586240, "rss_max": 121634816,
     "heap_avg": 71203868, "goroutines": 17}
  ]
}
```

Mỗi điểm có cả trung bình lẫn đỉnh. Gộp chỉ giữ trung bình sẽ xóa mất đúng thứ cần
tìm: một nhịp tăng ba mươi giây biến mất hoàn toàn trong khoảng gộp một giờ.

### `GET /health`

Không cần xác thực. Dùng cho giám sát.

```json
{
  "status": "degraded",
  "checks": {
    "database":      { "ok": true,  "latency_ms": 3 },
    "querylog":      { "ok": true,  "last_event_age_s": 12,
                       "events_accepted": 128401, "resolutions_accepted": 119872 },
    "jobs":          { "ok": true,  "pending": 4, "failed_24h": 0 },
    "sources":       { "ok": false, "message": "Hagezi Pro: 404 lần cuối" },
    "publish":       { "ok": true,  "last_publish_age_s": 3421 }
  }
}
```

`status` là `ok`, `degraded`, hoặc `down`. HTTP luôn 200 trừ khi `down` thì 503.

Kiểm tra `querylog.last_event_age_s` là quan trọng nhất: nếu vượt 600 giây nghĩa là
sniffer trên MikroTik đã dừng — lỗi thường gặp nhất sau khi router reboot.

`querylog.resolutions_accepted` đứng yên ở 0 trong khi `events_accepted` vẫn tăng
nghĩa là router chỉ mirror truy vấn chứ không mirror bản ghi trả lời. Khi đó bảng
`domain_ips` rỗng vĩnh viễn và mọi tính năng điều tra theo IP im lặng không có dữ
liệu — không có lỗi nào khác báo ra. Kiểm tra `filter-port=53` trên sniffer.

### `GET /jobs/:id`

```json
{
  "id": "01J…", "kind": "rescore", "state": "running",
  "progress": { "done": 120340, "total": 198234 },
  "started_at": "…", "finished_at": null, "error": null
}
```

### `GET /events` — SSE

Luồng sự kiện đẩy về UI. Dùng cho dashboard thời gian thực và cập nhật tiến độ job.

```
event: job_progress
data: {"id":"01J…","done":120340,"total":198234}

event: domain_staged
data: {"id":4821,"name":"metrics.trangweb.vn","score":7.5}

event: publish_done
data: {"category":"ads","entry_count":182451}
```

Chọn SSE thay vì WebSocket: luồng một chiều, tự động kết nối lại, đi qua proxy dễ
dàng, và không cần thư viện phía client.

---

## 9. Hỏi AI

Nhóm endpoint `/ai/*` là **tuỳ chọn** và có tài liệu riêng:
[09-ai.md](09-ai.md).

## 10. Một nguồn sự thật giữa Go và TypeScript

Kiểu dữ liệu phía TypeScript khai báo tay trong `web/src/api/types.ts`, phản chiếu các
struct Go ở `internal/store` và `internal/api`.

**Vì sao không sinh tự động từ OpenAPI.** Bề mặt API vừa đủ nhỏ để giữ đồng bộ bằng
mắt, và một bước sinh code là một thứ nữa có thể hỏng trong quá trình build, một công
cụ nữa phải cài, và một file nữa phải kiểm tra trong CI. Đánh đổi: đổi tên trường ở Go
mà quên sửa `types.ts` sẽ không bị bắt lúc biên dịch.

Bù lại bằng hai thứ:

- **Bảng đặt tên bắt buộc** ở [07 §4](07-development.md): một khái niệm dùng đúng một
  từ ở cả ba tầng, nên tên trường đoán được chứ không phải tra.
- **Test API chạy trên CSDL thật** cho mọi endpoint và mọi mã lỗi, trong đó có test
  khẳng định mọi trường dạng danh sách trả về `[]` chứ không bao giờ là `null` — đây
  là loại lệch hợp đồng khó lần ra nhất, vì nó chỉ lộ ra khi gặp đúng một bản ghi rỗng.

Nếu bề mặt API lớn thêm đáng kể, sinh code từ OpenAPI là bước tiếp theo hợp lý.

## 11. Endpoint có thêm so với đặc tả gốc

| Endpoint | Việc |
|---|---|
| `GET /unblock-requests` | Danh sách yêu cầu mở chặn đang chờ, cho dashboard quản trị |
| `POST /unblock-requests/:id/resolve` | Chấp nhận hoặc từ chối một yêu cầu |
| `GET /settings/protect` | Danh sách bảo vệ cứng (chỉ đọc) và mềm |
| `PUT /settings/protect` | Sửa danh sách bảo vệ mềm |
| `PUT /settings/lifecycle` | Ngưỡng vòng đời (chờ duyệt, hạn xác nhận lại) |
| `PUT /settings/analysis` | Bật tắt phân tích HTTP, và đặt hoặc gỡ khóa API VirusTotal |
| `PUT /settings/publish` | Địa chỉ IP mọi domain bị chặn trỏ về trong file hosts |
| `PUT /settings/auth` | Bật tắt yêu cầu đăng nhập |
| `POST /settings/lookup/:kind/refresh` | Tải lại bảng tra cứu cục bộ |
| `GET /stats/resources` | RAM và CPU của chính dịch vụ, gộp theo khoảng |
| `GET /graph` | Bản đồ quan hệ toàn mạng; bậc đếm quan hệ theo cả hai chiều |
| `GET /metrics` | Chỉ số Prometheus; bảo vệ bằng bearer token nếu có cấu hình |

### Chế độ không cần đăng nhập

`PUT /settings/auth` nhận một trường duy nhất: `{"disabled": true|false}`. Phản hồi là
khối `auth` của `GET /settings`:

```json
{ "disabled": true, "disabled_default": false, "acting_as": "admin" }
```

`disabled_default` là giá trị `DNSGUARD_AUTH_DISABLED`, dùng khi chưa ai đụng tới công
tắc; giá trị lưu trong bảng `settings` thắng biến môi trường đó.

`acting_as` là tài khoản mà mọi thao tác được ghi dưới tên khi không ai đăng nhập. Phiên
dựng tại chỗ đứng tên **tài khoản quản trị thật** có id nhỏ nhất chứ không phải một danh
tính bịa ra: `decisions.actor_id` là khóa ngoại tới `users(id)`, nên một id không tồn
tại sẽ làm hỏng chính việc ghi quyết định.

Hai hệ quả phải biết trước khi bật:

- Bất kỳ ai tới được cổng HTTP đều có **toàn quyền quản trị**. Đây là công tắc dành cho
  mạng nội bộ tin được, không dành cho máy chủ mở ra Internet.
- Không còn tài khoản quản trị nào đang hoạt động thì chế độ này **đóng cửa** chứ không
  mở toang: mọi request trả `401`. Bật lên trong tình trạng đó bị từ chối với `422`
  `validation_failed`.

Tắt lại không cần mật khẩu và không hủy phiên nào: `GET /auth/me` kế tiếp trả `401`, và
giao diện tự đưa người dùng về trang đăng nhập. Mật khẩu cũ vẫn nguyên trong CSDL suốt
thời gian chế độ này bật, nên `POST /auth/password` vẫn hoạt động và vẫn đòi mật khẩu
hiện tại.

### Khóa API VirusTotal

`PUT /settings/analysis` nhận `vt_api_key`. Trường này là con trỏ trong mã: vắng mặt
nghĩa là giữ nguyên, chuỗi rỗng nghĩa là gỡ khóa.

Khóa được kiểm tra bằng một lượt gọi thật tới VirusTotal trước khi lưu — lưu một khóa
gõ sai nghĩa là nguồn im lặng hỏng, mọi lượt tra đều trượt, và không ai biết cho tới
khi đọc log. Hết quota vẫn coi là khóa hợp lệ: VirusTotal phải nhận ra khóa mới đếm
được quota của nó.

**Khóa không bao giờ được trả về.** `GET /settings` chỉ trả `vt_configured`,
`vt_key_hint` (bốn ký tự cuối) và `vt_from_env`. Không màn hình nào cần khóa đầy đủ,
nên trả nó ra chỉ thêm chỗ rò rỉ qua log truy cập hay ảnh chụp màn hình.

### Địa chỉ xuất bản

`PUT /settings/publish` nhận `sink_address` — địa chỉ IP đứng đầu mỗi dòng trong file
hosts. Chỉ nhận địa chỉ IP hợp lệ (v4 hoặc v6), không nhận tên miền: một tên miền ở
cột đó làm phần lớn phần mềm đọc file bỏ qua cả dòng, và mạng mất chặn mà không có
lỗi nào. Giá trị được chuẩn hóa trước khi lưu, nên `0:0:0:0:0:0:0:1` và `::1` không
sinh ra hai checksum khác nhau.

Đổi địa chỉ không tự xuất bản lại. Địa chỉ mới có tác dụng từ lần xuất bản kế tiếp, và
vì checksum tính cả địa chỉ nên lần đó chắc chắn được ghi lại chứ không bị bỏ qua vì
"không có gì thay đổi".
