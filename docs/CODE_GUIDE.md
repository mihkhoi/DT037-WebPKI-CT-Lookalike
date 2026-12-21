# Cách đọc và tự sửa code

## Bản đồ các phần

```text
01–07: nguồn công khai → bản gốc → tên DNS → chuẩn hóa
scoring_utils.py + scoring_unicode_utils.py: năm quy tắc tính điểm
08–11: chạy có kiểm soát → đối chiếu nguồn → phân tích lỗi
13–14 + ct_evidence_utils.py: phản hồi API → chữ ký/proof → truy vết
review_store.py: hồ sơ bất biến + phiếu thật lưu riêng + lịch sử sửa
ct_review_metrics.py: nhãn → đồng thuận/thiếu → metric và giới hạn
review_server.py + web/: giao diện local và giải thích
paper_reproduction.py: kiểm nguồn thông báo → tái tính biểu quyết
operational_evaluation.py: timing quan sát + replay riêng
project_io.py: đọc CSV, tìm phiên mới nhất, SHA-256 dùng chung
```

Các tệp có số 15–18 là điểm chạy, không chứa lại toàn bộ thuật toán. Bạn đọc mô-đun có tên chức năng khi muốn hiểu chi tiết. Các bước 01–14 là phiên code bạn đã thực hành, giữ để đối chiếu các kết quả/chứng cứ đã đóng băng; không tự định dạng lại những tệp đã nằm trong checksum thí nghiệm khi chưa tạo phiên mới.

## Ba hàm nên hiểu trước

1. `normalize_domain(value)` trong `domain_utils.py`: biến một tên DNS thành các trường danh tính và cấu trúc. Nó không biết tên miền có lừa đảo hay không.
2. `score_candidate(candidate, brands, policy)` trong `scoring_unicode_utils.py`: chạy quy tắc được yêu cầu, trả điểm thành phần và lý do. Ba chính sách cũ dùng lại hàm gốc để giữ baseline.
3. `consensus_records(packet, state)` trong `review_store.py`: chỉ chuyển hai phiếu thật thành relevance nếu quy tắc đồng thuận thỏa. Nó không gọi hàm tính điểm để tạo nhãn.

Trong `ct_review_metrics.evaluate`, chú ý nhánh `unknown`: vẫn giữ mẫu số của top-k, chỉ xuất giới hạn dưới/trên. Không lọc bỏ hồ sơ khó để tăng precision.

## Khi muốn sửa thuật toán

Sao lưu phiên hiện tại; đặt tên biến thể mới, thêm vào cấu hình và kiểm thử với ví dụ `.test`/chuỗi trong bộ nhớ. Không thêm ví dụ tự tạo vào raw CT hay PhishTank. Chạy lại các bước đánh giá vào thư mục phiên mới. Nếu đã xem hồ sơ test để sửa quy tắc, coi chúng là development; cần snapshot giữ lại mới cho kết luận cuối.

Ví dụ chuỗi cần phân biệt: `notgoogle.com` khác `google.login-check.com`; tên đăng ký có thể không chứa thương hiệu nhưng nhãn phụ có. Đây là ví dụ nhập tay, không xác nhận trạng thái website. Kiểm xem bộ sinh ứng viên, điểm, ranh giới danh mục và grouping cùng dùng một danh tính chuẩn hóa.

## Quy ước code mới

- Tên hàm/biến nói lên việc làm; phần xử lý không đặt trong HTML.
- I/O và checksum dùng `project_io`; không tạo một bản chấm điểm riêng trong giao diện.
- Các hàm metric nhận dữ liệu và trả kết quả; phần CLI chịu trách nhiệm đọc/ghi.
- Không dùng `eval`, không thực thi dữ liệu từ API, không tạo HTML bằng chuỗi chứa tên miền/ghi chú của người dùng.
- Lưu phiếu bằng ghi tệp tạm và thay nguyên tử; kiểm revision để tránh hai cửa sổ ghi đè nhau. Giữ journal để đối chiếu thay đổi.
- Không ghi secret, URL nghi vấn hoặc ghi chú cá nhân vào request log; không mở website ứng viên tự động.

## Kiểm code và kiểm thử

Chỉ chạy tests không cần cài thêm công cụ định dạng:

```powershell
.\.venv\Scripts\python.exe -X utf8 -m unittest discover -s tests -v
```

Cài công cụ phát triển tùy chọn, đã khóa phiên bản:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.lock
.\.venv\Scripts\python.exe -m ruff check project_io.py review_store.py review_server.py ct_review_metrics.py paper_reproduction.py operational_evaluation.py tests/test_review_workflow.py tests/test_paper_and_operations.py
.\.venv\Scripts\python.exe -m ruff format --check project_io.py review_store.py review_server.py ct_review_metrics.py paper_reproduction.py operational_evaluation.py
```

Không chạy formatter toàn bộ source đã đóng băng rồi bỏ qua checksum. Các fixture kiểm thử chỉ nằm ở thư mục tạm; các lượt mô phỏng A/B trong tests không phải nhãn người duyệt của nghiên cứu.

Giao diện đã được kiểm tự động ở desktop và màn hình hẹp, gồm đọc nguồn, tính điểm, mở hồ sơ và kiểm không phát sinh request ra ngoài localhost. Kiểm HTTP có sai Origin/Host/CSRF, nhãn không hợp lệ và đường dẫn vượt thư mục. Đây là kiểm tra prototype, không tuyên bố máy chủ đủ điều kiện public deployment.
