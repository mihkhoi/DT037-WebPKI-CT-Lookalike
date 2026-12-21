# Nguồn, phiên bản, điều khoản và truy vết dữ liệu

Giữ dữ liệu gốc riêng với bảng dẫn xuất; mọi lần tải có URL, thời điểm và SHA-256 trong metadata/manifest. Các URL dưới đây là nguồn dữ liệu hoặc tài liệu, không phải các website ứng viên cần duyệt.

| Nguồn | Phiên đã dùng | Điều khoản / cách ghi nhận |
|---|---|---|
| [Google CT log list](https://www.gstatic.com/ct/log_list/v3/log_list.json) | 99.6 tải 09/12/2026 cho thực nghiệm; 100.0 trong phiên chứng cứ 11/12 | Lưu URL [tài liệu log list](https://googlechrome.github.io/CertificateTransparency/log_lists.html) trong metadata; không tự gán một giấy phép mới cho dữ liệu nguồn |
| CT API Google/Cloudflare/DigiCert | Tên log, trạng thái, key, log ID, tree_size, index và ngày CT được lưu | Chỉ gọi endpoint CT công khai theo ngân sách; giữ attribution nhà vận hành và giới hạn kiểm chứng |
| [PhishTank](https://www.phishtank.org/developer_info.php) | `online-valid.csv.gz`, tải 10/12/2026 01:09:38 UTC, 42.164 hồ sơ URL | Giữ nguồn và tài liệu sử dụng; nguồn công khai không đồng nghĩa có quyền cấp lại giấy phép. Không phát hành URL nghi vấn thành liên kết thao tác |
| [Public Suffix List](https://publicsuffix.org/list/public_suffix_list.dat) | Bản đóng băng, SHA-256 bắt đầu `722081d75d49` | Giữ thông báo giấy phép của tệp nguồn và URL; bật PRIVATE để giữ ranh giới tenant |
| [Unicode confusables](https://www.unicode.org/Public/security/latest/confusables.txt) | Bảng 18.0.0, tải 10/12; SHA-256 bắt đầu `6ed3ee967c9d` | Giữ header và [điều khoản Unicode](https://www.unicode.org/terms_of_use.html); phiên bản `unicodedata` Python ghi riêng |
| Bài báo tyaf018 | PDF 16 trang, SHA-256 bắt đầu `0d659b925097` | CC BY-NC 4.0 theo PDF; ghi tác giả, DOI và vị trí bảng khi dùng lại |
| Thông báo CA/Browser Forum | 10 HTML năm 2016, tải 09/11/2026 trong phần giữa kỳ | Giữ từng URL/SHA và mốc tải cũ trong `paper_replication/sources_manifest.json`; không khẳng định website cấp giấy phép riêng khi chưa xác minh |
| Danh mục thương hiệu | 10 thương hiệu do đồ án chọn, có URL nguồn trong `brands.csv` | Danh mục chưa bao phủ mọi miền thuộc tổ chức; chỉ dùng như cấu hình/phép lọc tham chiếu |

## Checksum đầy đủ và schema

`data/raw/log_list_metadata.json`, `data/raw/public_suffix_list.metadata.json`, `data/raw/unicode/confusables.metadata.json`, `data/raw/phishtank/20261210/metadata.json` chứa thông tin nguồn. CT có sidecar metadata cho từng phản hồi. `artifact_manifest.json` kiểm toàn bộ artifact trong mỗi phiên; ZIP có tệp `.sha256` riêng.

CT raw JSON có `entries[].leaf_input` và `extra_data`; tên dùng làm danh tính đọc từ certificate/TBSCertificate đã ghi trong leaf. Bảng normalized giữ `domain_ascii`, `domain_unicode`, `registered_domain`, `subdomain`, suffix, wildcard và IDN. Bảng score giữ policy, thương hiệu gần nhất, điểm thành phần, lý do, cờ danh mục; bảng nguồn nối log/leaf/API/checksum. PhishTank raw là URL-level records, không biến cả hostname thành nhãn phishing cho mọi URL.

## Chất lượng đã quan sát

3.072 mục CT giải mã được, 5.241 lượt DNS và 248 mục không có DNS SAN; không gọi việc thiếu DNS là lỗi parse. Có 4.279 chuỗi SAN riêng, 4.205 hostname để so sánh, 352 nhóm PSL, 397 lượt wildcard và 1 ứng viên IDN. PhishTank có 83 hồ sơ bị loại ở chuẩn hóa, giữ lý do; 42.081 qua chuẩn hóa, 15.668 hostname và 18 host IDN.

Không có hostname CT quan sát chính xác không-wildcard trùng với hostname PhishTank trong hai snapshot. Vì vậy không có ground truth CT được tạo bằng phép join này. Tập 544 cặp tham chiếu thương hiệu không có host IDN; không lấy cải thiện ở tập đó để tuyên bố đã chứng minh phát hiện IDN tốt hơn.

Các bản nguồn được giữ phục vụ kiểm chứng học thuật tại máy và gói nộp riêng. Khi công khai repo hoặc đăng dữ liệu, cần kiểm lại điều khoản của từng nguồn và chỉ chia sẻ phần được phép; mã nguồn của đồ án không làm thay đổi quyền của dữ liệu bên thứ ba.
