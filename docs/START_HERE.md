# Bắt đầu ở đây — hiểu bài và chạy demo DT037

## 1. Bài của mình làm gì?

Tên đề tài: **Giám sát chứng thư WebPKI và phát hiện domain look-alike**.

Đầu vào là bản ghi chứng thư trong CT công khai. Chương trình đọc DNS trong SAN, tách tên miền đăng ký và tên miền phụ, so sánh với danh mục 10 thương hiệu, rồi xếp những tên cần xem xét. Người phân tích xem hồ sơ và đưa ra đánh giá có căn cứ. Điểm thuật toán không phải kết luận website độc hại.

Bài báo DOI [10.1093/cybsec/tyaf018](https://doi.org/10.1093/cybsec/tyaf018) nghiên cứu quản trị WebPKI. Đồ án có hai phần: tái hiện có chọn lọc quy tắc biểu quyết của bài báo trên thông báo CA/Browser Forum có thật; phát triển nguyên mẫu giám sát CT và xếp hạng tên miền. Không gọi năm quy tắc B0–B2 là mô hình học sâu của tác giả. Đọc `PAPER_REPRODUCTION.md` để phân biệt đóng góp của hai bên.

## 2. Chạy demo giao diện

Trong PowerShell:

```powershell
cd <thu-muc-du-an>
.\run-demo.cmd
```

Giữ cửa sổ này mở. Dùng trình duyệt vào **http://127.0.0.1:8037**. Không cần tải lại dữ liệu hoặc bật mạng cho ba màn hình demo. Dừng bằng **Ctrl+C** tại cửa sổ PowerShell.

Nếu máy báo cổng đang được dùng, kiểm tra xem demo đã mở trong một cửa sổ khác chưa. Có thể dùng cổng khác:

```powershell
.\.venv\Scripts\python.exe -X utf8 .\15_review_ui.py --port 8038
```

Khi đó mở http://127.0.0.1:8038. Đừng dùng địa chỉ cổng 8037 cho lệnh vừa đổi sang 8038.

## 3. Demo theo thứ tự trong khoảng 5–7 phút

Đã có thêm tab **04 · Cảnh báo CT** để demo cursor và hàng đợi. Sau ba màn hình dưới đây, làm theo [kịch bản giám sát CT](CT_MONITOR_DEMO.md): đọc 1 lô, dừng/mở lại, đọc tiếp, chạy lại để kiểm chống trùng. Mở trang không tự gọi API CT; chọn replay để demo không cần mạng.

### Màn hình 01 — Nguồn dữ liệu (1–2 phút)

Chỉ bốn ô số liệu: 3.072 mục CT thực nghiệm, 4.205 hostname CT, 42.164 hồ sơ URL PhishTank và số mục của phiên thu mới. Đây là các đơn vị khác nhau. Một chứng thư có thể chứa nhiều DNS trong SAN; một hostname có thể có nhiều URL hoặc xuất hiện trong nhiều chứng thư.

Chọn một nhà vận hành trong hồ sơ truy vết. Tìm `original_api_url`, `leaf_index`, `raw_dns_name`, `ct_timestamp_utc`, `original_download_at_utc`, `normalized` và `scores`. Chỉ ra rằng thời điểm CT và thời điểm tải khác nhau. Google trong mẫu là log chỉ đọc, có leaf lịch sử.

Mở thêm `outputs/for_presentation/latest.json` để tìm thư mục hình mới nhất. Hình `00_luong_du_lieu_thuc_nghiem.png` thể hiện luồng CT và PhishTank. `NGUON_HINH.csv` nối mỗi hình với bảng nguồn và checksum.

### Màn hình 02 — Giải thích điểm (2 phút)

Thử lần lượt ba nút có sẵn. Các chuỗi nhập mẫu phục vụ giải thích; chúng không được đưa vào số liệu thực nghiệm và không xác nhận website là giả mạo. Chương trình không truy cập các tên này. Dùng hậu tố có trong PSL để đi qua cùng hàm chuẩn hóa; `.test` không nằm trong bản PSL nên được từ chối trong luồng này.

| Đầu vào | Điều cần giải thích |
|---|---|
| `mail.google.com` | Tên đăng ký là `google.com`, tên phụ là `mail`. Điểm giống Google có thể bằng 1, nhưng quy tắc khớp danh mục loại khỏi hàng đợi. Khớp danh mục chưa xác minh toàn bộ quyền sở hữu. |
| `goog1e.com` | Nhãn đăng ký có chữ số giống chữ cái. So sánh điểm ASCII với skeleton để thấy tác dụng và giới hạn của ánh xạ. Không kết luận ví dụ này là một website tấn công thật. |
| `google.login-check.com` | Tên đăng ký là `login-check.com`; `google` là nhãn phụ. B1_S/B2 kiểm tra nguyên một nhãn phụ; đây là nhánh bổ sung so với chỉ so nhãn đăng ký. |

Trong bảng có điểm tổng, Levenshtein, Jaro–Winkler, tín hiệu nhãn phụ, cờ khớp danh mục và cờ cần duyệt ở ngưỡng 0,8. Với B0, Jaro–Winkler không được dùng. Điểm 1 do nhãn phụ khớp đầy đủ là quy tắc ưu tiên, không phải xác suất phishing 100%.

### Màn hình 03 — Người phân tích duyệt (1–2 phút)

Chọn hồ sơ, xem toàn bộ hostname và mở phần nguồn CT. Chỉ ra thương hiệu được hỏi, tên miền đăng ký, A-label/Unicode, quan sát wildcard và chỉ số leaf.

Khi chỉ thuyết trình thử, **không điền phiếu giả để làm đẹp kết quả**. Có thể giới thiệu các ô nhãn, bằng chứng, lập luận và xác nhận. Nhãn thật chỉ lưu khi chính người duyệt đã đọc hồ sơ và tự đánh giá.

Nếu tự duyệt thực sự, dùng phiếu A và một mã nhất quán. Người khác dùng phiếu B với mã riêng. Chưa có người thứ hai thì giữ B trống. Mỗi phiếu chỉ hiện câu trả lời của phiếu đó; việc đổi phiếu trên cùng máy không phải cơ chế xác thực danh tính. Hai người cần tuân thủ quy trình duyệt độc lập trong `CT_REVIEW_GUIDE.md`.

## 4. Chạy phần tái hiện bài báo

```powershell
.\.venv\Scripts\python.exe -X utf8 .\17_reproduce_paper.py
```

Kết quả mong đợi: số liệu công bố của Table 2 là **167/7/8/4**; 10 thông báo thật trong tập con có 9 đủ quorum, ma trận **7/1/1/0**. Chương trình kiểm checksum HTML/PDF, sáu số YES/NO/abstain mỗi ballot và kết quả thông qua trước khi tổng hợp. Hai tập khác thời gian và quy mô, nên không so tỷ lệ rồi tuyên bố vượt tác giả.

## 5. Chạy đánh giá sau khi có nhãn thật

```powershell
.\.venv\Scripts\python.exe -X utf8 .\16_evaluate_ct_reviews.py
```

Nhãn được lưu tại `outputs/reviews/state.json`, tách khỏi dữ liệu đóng băng. Kết quả mới nằm ở `outputs/ct_review_evaluation/<phiên>/`; `latest.json` trỏ đến phiên gần nhất.

Hiện chưa có phiếu thật: 94 hồ sơ đều thiếu nhãn; precision và nDCG người duyệt là `null`. Chương trình xuất giới hạn dưới/trên của precision để thấy mức chưa biết, không tự đổi nhãn thiếu thành 0. Chỉ khi top-k đủ đồng thuận mới có point precision; nDCG yêu cầu toàn bộ hợp mẫu đã giải quyết để có mẫu số relevance rõ ràng. Bất đồng được giữ nguyên, không tự chọn nhãn thuận lợi.

## 6. Đọc thời gian và chi phí chạy

```powershell
.\.venv\Scripts\python.exe -X utf8 .\18_measure_operations.py
```

Có hai phép đo được ghi tên rõ trong kết quả: độ trễ nhận lô → quyết định chấm điểm ở phiên polling thật; độ trễ đưa vào hàng đợi khi phát lại dữ liệu đã lưu trên máy. Phiên đầu có 40 mục và chưa có cảnh báo B2; phiên bổ sung có 320 mục và 6 hostname được gắn cờ cần duyệt. Độ trễ quyết định này không bao gồm polling/proof, không phải độ trễ gửi thông báo hoặc thời gian phát hiện trước cuộc tấn công. Không lấy thời gian phát lại thay cho phép đo trực tiếp.

## 6a. Tập thu sau khi khóa phương pháp

Bước `19_prepare_prospective_pool.py --collect` đã lưu giao thức trước khi gọi CT API và kiểm mã/dữ liệu đầu vào không thay đổi trong lúc thu. Phiên 11/12 thu được 320 mục CT, 1.020 lượt DNS. Sau khi loại log không usable, leaf trước thời điểm đăng ký và nhóm miền đã thấy trong development, còn 399 hostname / 118 nhóm miền; 111 hồ sơ trong hợp top-50 chờ người duyệt. Đây chưa phải kết quả chất lượng test.

Đường dẫn phiên nằm trong `outputs/prospective_evaluation/latest.json`. Để duyệt tập mới, dùng hai lệnh bên dưới. Phiếu được lưu riêng trong `outputs/reviews_prospective/state.json`; kết quả đánh giá ở `outputs/ct_review_evaluation_prospective`. Không dùng nhãn của 94 hồ sơ development để thay nhãn tập mới.

```powershell
.\.venv\Scripts\python.exe -X utf8 .\15_review_ui.py --prospective
.\.venv\Scripts\python.exe -X utf8 .\16_evaluate_ct_reviews.py --prospective
```

Lệnh giao diện chạy liên tục: dùng cửa sổ PowerShell thứ hai cho lệnh đánh giá, hoặc dừng bằng Ctrl+C trước khi chạy lệnh thứ hai.

Lệnh `19_prepare_prospective_pool.py` không có `--collect` chỉ đăng ký cấu hình, không gọi mạng. Có `--collect` sẽ tạo giao thức mới và thu dữ liệu sau nó; không nhận một snapshot đã xem làm holdout bằng cách đổi tên.

## 7. Nếu thầy hỏi code nằm ở đâu

Đọc theo thứ tự: `domain_utils.py` → `scoring_utils.py` → `scoring_unicode_utils.py` → `review_store.py` → `ct_review_metrics.py`. `15_review_ui.py`–`18_measure_operations.py` là các điểm chạy ngắn; phần xử lý được đặt trong mô-đun có tên theo chức năng. HTML/CSS/JavaScript ở `web/` chỉ gọi máy chủ local, hiển thị chuỗi bằng `textContent` và không mở website ứng viên.

Đọc `METHOD_AND_PROTOCOL.md` cho công thức/giả thuyết và `CODE_GUIDE.md` cho cấu trúc. Có thể chạy toàn bộ kiểm tra bằng `run-final-checks.cmd`. Cần hiểu các giới hạn trước khi dùng số liệu vào báo cáo.
