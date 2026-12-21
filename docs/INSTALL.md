# Cài đặt và tái chạy từ đầu

## Máy mới hoặc thư mục giải nén

Môi trường đã dùng: Python 3.14.0 trên Windows. Cài Python 3.14, giải nén gói code vào thư mục riêng và mở PowerShell tại thư mục chứa README. Không chép `.venv` từ máy khác.

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe -m pip check
.\run-demo.cmd
```

Mở http://127.0.0.1:8037. Cài thư viện cần mạng; demo và phân tích snapshot không cần mạng. Lệnh gọi trực tiếp Python trong `.venv`, không cần bật execution policy. Nếu cổng bận, dừng demo trước hoặc dùng `15_review_ui.py --port 8038` rồi mở đúng cổng đó.

## Tái chạy kết quả

```powershell
.\run-analysis.cmd
.\run-final-checks.cmd
```

Lệnh đầu tạo các phiên mới 09–12 từ snapshot cũ. Lệnh sau kiểm tests/phiếu/paper/vận hành và xuất hình; không thu mạng. `latest.json` trong từng nhóm kết quả trỏ đến phiên mới nhất. Thời gian chạy có thể khác theo máy; điểm/ranking cùng đầu vào phải khớp. Đừng thay dữ liệu nguồn bằng feed hiện tại rồi gọi là cùng thí nghiệm.

`01_collect_log_list.py`–`07_prepare_phishtank.py` là code tải/chuẩn bị đã dùng, kèm manifest và dữ liệu nguyên gốc trong gói. Chạy lại feed động sẽ lấy phiên hiện tại, không bảo đảm còn trả đúng snapshot tháng 12/2026. Vì vậy tái lập số liệu cũ dùng bản raw đã đóng băng; thu phiên mới bằng bước 13/19 và lưu riêng.

## Các lệnh riêng

```powershell
.\.venv\Scripts\python.exe -X utf8 .\16_evaluate_ct_reviews.py
.\.venv\Scripts\python.exe -X utf8 .\16_evaluate_ct_reviews.py --prospective
.\.venv\Scripts\python.exe -X utf8 .\17_reproduce_paper.py
.\.venv\Scripts\python.exe -X utf8 .\18_measure_operations.py
.\.venv\Scripts\python.exe -X utf8 .\20_build_submission.py
```

Chưa có nhãn thì precision/nDCG người duyệt vẫn `null`. Đó là trạng thái dữ liệu, không phải lỗi cài đặt.

Kiểm lại nguồn CT ngoại tuyến bằng `13_capture_data_flow.py --verify <thư-mục-phiên>` hoặc `14_build_dataflow_evidence.py --verify <thư-mục-phiên>`. Hai chế độ này không gọi mạng. Kiểm gói giải nén bằng `20_build_submission.py --verify <thư-mục-giải-nén>`.

## Thu dữ liệu mới có chủ đích

```powershell
.\.venv\Scripts\python.exe -X utf8 .\13_capture_data_flow.py --cycles 3 --budget 64 --interval 2
.\.venv\Scripts\python.exe -X utf8 .\19_prepare_prospective_pool.py --collect
```

Hai lệnh này độc lập: lệnh thứ hai tự đăng ký phương pháp rồi gọi collector, nên không cần chạy lệnh thứ nhất ngay trước nó. Chúng chỉ truy cập danh mục/API CT công khai, không mở website ứng viên. Tên log cấu hình theo năm 2026 có thể về sau đổi trạng thái hoặc ngừng phục vụ; lưu lại lỗi và dùng snapshot đã thu để demo khi API không còn khả dụng.

Phiếu thật nằm ngoài snapshot ở `outputs/reviews` hoặc `outputs/reviews_prospective`. Sao lưu riêng trước khi chuyển máy. Gói nộp mặc định không kèm kho phiếu có ghi chú cá nhân. Với bảng đánh giá, bản chụp trạng thái phiếu riêng được thay bằng thông báo lược bỏ và manifest cho bản đã lọc; các bảng tổng hợp giữ nguyên. Nguồn phiếu vẫn ở máy gốc để kiểm chứng có kiểm soát.
