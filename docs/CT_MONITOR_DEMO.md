# Demo cảnh báo CT và tiếp tục vị trí đã đọc

## Mục tiêu và thuật toán

Phần bổ sung nối CT → chuẩn hóa → chấm điểm → hàng đợi trên giao diện. Vẫn dùng nguyên B0, B1, B1_U, B1_S, B2; không sửa hàm tính điểm, danh mục hay ngưỡng của các thí nghiệm cũ. Hàng đợi hiện dùng B2 ≥ 0,8 và loại trường hợp khớp danh mục tham chiếu. Mỗi hồ sơ vẫn lưu điểm cả năm phương án để giải thích.

Năm phương án đã đủ cho phạm vi so sánh baseline–biến thể của đồ án: B0 dùng Levenshtein; B1 thêm Jaro–Winkler; B1_U thêm biểu diễn Unicode/skeleton; B1_S thêm khớp nguyên nhãn phụ; B2 kết hợp hai nhánh bổ sung. Đánh giá cần nhãn thật để kết luận chất lượng. Việc thêm hệ thống giám sát không chứng minh B2 chính xác hơn.

Phần mới là cơ chế vận hành: cursor bền vững, giao dịch nguyên tử, chống trùng và cập nhật trạng thái trên giao diện. Cảnh báo vẫn là tên cần xem xét, không phải kết luận giả mạo hoặc phishing.

```mermaid
flowchart LR
    A[CT API hoặc bản CT thật đã lưu] --> B[Kiểm nguồn, chữ ký và phạm vi proof]
    B --> C[SAN DNS → IDNA và PSL]
    C --> D[Năm phương án có sẵn]
    D --> E[Giao dịch SQLite]
    E --> F[Bản ghi + quan sát + cảnh báo + cursor]
    F --> G[Giao diện đọc sau commit]
```

## Chạy giao diện

```powershell
cd <thu-muc-du-an>
.\run-demo.cmd
```

Mở http://127.0.0.1:8037 và chọn **04 · Cảnh báo CT**. Máy chủ không tự bắt đầu gọi CT API khi mở trang.

## Kịch bản 1 — Dùng bản CT thật đã lưu, không cần mạng

1. Giữ nguồn **Phát lại CT đã lưu**. Với thư mục giám sát mới, số đếm ban đầu bằng 0.
2. Bấm **Đọc tiếp 1 lượt**. Chương trình ghi lô đầu tiên: **27 mục CT, 4 tên cần xem xét**. Google trong bản lưu là lịch sử readonly; giao diện ghi rõ đây là phát lại.
3. Xem bảng cursor: Google bắt đầu tại **3501950693**, đọc tiếp tại **3501950720**. Phản hồi thực tế có 27 mục nên vị trí tăng 27, không nhảy theo số mục đã yêu cầu.
4. Bấm **Xem hồ sơ**. Đọc điểm B0–B2, lý do, tên đăng ký/nhãn phụ, URL API, leaf index, checksum, ngày CT, ngày tải gốc và lúc phát lại/ghi hàng đợi.
5. Thử lưu **Đã xem** hoặc **Chưa đủ căn cứ** cùng ghi chú. Đây là trạng thái công việc; nó không điền phiếu nhãn A/B.
6. Nhấn **Ctrl+C** ở PowerShell, chạy lại `run-demo.cmd`, mở lại tab 04. Vẫn có 27 mục/4 cảnh báo và trạng thái đã lưu.
7. Bấm **Chạy**. Chương trình bỏ qua các lô đã ghi và đọc phần còn lại, đạt **320 mục, 990 hostname riêng và 6 cảnh báo riêng biệt**.
8. Bấm **Chạy** thêm lần nữa. Số mục/cảnh báo không tăng; chi tiết lần chạy báo 0 mục mới, 0 cảnh báo mới, 7 lô đã có. Đây là bằng chứng chống trùng.
9. Chọn **Xuất chứng cứ JSON**. Tệp có cursor, nguồn và quyết định; ghi chú riêng được lược khỏi bản xuất.

Nếu đã chạy xong bản lưu trước đó, số đếm 320/6 được phục hồi ngay khi mở. Đó là hành vi tiếp tục đúng trạng thái. Để thuyết trình lại từ đầu mà giữ nguyên lịch sử cũ, dừng máy chủ rồi dùng một thư mục mới:

```powershell
.\.venv\Scripts\python.exe -X utf8 .\15_review_ui.py --monitor-root outputs/ct_monitor/demo-02
```

Không cần xóa database cũ. Mỗi thư mục giám sát có trạng thái độc lập.

## Kịch bản 2 — Đọc API CT công khai

1. Chọn nguồn **Thu CT từ API công khai** khi worker đang dừng.
2. Bấm **Đọc tiếp 1 lượt** để đọc một chu kỳ có ngân sách, hoặc **Chạy** để lặp tới khi bấm Dừng.
3. Lần đầu mỗi log khởi tạo từ tối đa 64 mục cuối của đầu cây đã kiểm. Những lần sau dùng cursor đã lưu, kể cả sau khi tắt/mở chương trình; không khởi tạo lại ở đuôi.
4. Bảng hiển thị tree size đã kiểm, vị trí đọc tiếp, số mục chưa đọc và lỗi nguồn. API có thể trả ít hơn số đã yêu cầu; cursor tăng theo số thực nhận và ghi thành công.
5. Bấm **Dừng** để yêu cầu dừng. Một yêu cầu mạng đang chạy có thể cần tới timeout mới kết thúc. Không đóng giao dịch đang ghi dở thành trạng thái thành công.

Chỉ các log cấu hình đang `usable` mới được đọc trực tiếp. Trong lần kiểm 11/12/2026, Google được bỏ qua vì readonly. Không phải mọi chu kỳ đều có tên đạt ngưỡng; bảng cảnh báo trống vẫn là một kết quả hợp lệ.

Chương trình chỉ gọi danh mục Google và endpoint CT đã cho phép, không mở website của tên miền đọc từ SAN. Mẫu đuôi và ngân sách nhỏ không bảo đảm theo kịp toàn bộ log; hãy dùng backlog để giải thích giới hạn.

## Vị trí lưu

```text
outputs/ct_monitor/replay/monitor.sqlite3
outputs/ct_monitor/live/monitor.sqlite3
outputs/ct_monitor/live/evidence/<phiên>/...
```

SQLite có thể tạo tệp `-wal`, `-shm` khi đang chạy. Dừng worker/máy chủ trước khi sao lưu thủ công cả thư mục. Đừng chỉ chép database đang ghi rồi bỏ các tệp liên quan. Ghi chú nằm trong database riêng, không nằm trong snapshot nghiên cứu.

Database giữ fingerprint của dữ liệu/phương pháp chấm điểm. Nếu đổi mã scoring, PSL, bảng Unicode, danh mục hoặc bộ dữ liệu phát lại, chương trình yêu cầu thư mục mới để giữ lịch sử cũ. Thay đổi giao diện không tự xóa cursor.

Trong gói chuyển máy, phản hồi HTTP kiểm thử được đặt ở thư mục `raw` với tên ngắn để tránh giới hạn đường dẫn Windows. `raw_source_map.json` nối đường dẫn gốc ghi trong JSON với đường dẫn rút gọn và SHA-256; nội dung phản hồi giữ nguyên. Database làm việc và ghi chú riêng không đi vào gói mặc định.

## Đảm bảo khi lỗi và chạy lại

- Một giao dịch ghi cả entries, observations, alerts và `next_index`. Ghi lỗi thì cả giao dịch rollback; không nhảy qua phần chưa được ghi.
- Khóa duy nhất `(log_id, leaf_index)` chặn bản ghi trùng. Khóa `(policy, hostname chuẩn hóa, brand)` gom cảnh báo cùng tên qua các leaf/log trong cùng database.
- Gặp lại tên ở bản ghi mới chỉ cập nhật số lượt/thời điểm, giữ trạng thái và ghi chú. Chạy lại đúng lô cũ không tăng số lượt.
- Khóa worker do hệ điều hành giữ ngăn hai tiến trình cùng đọc một database. Tiến trình bị kết thúc sẽ nhả khóa; SQLite phục hồi giao dịch chưa commit.
- Khi khởi động lại, kiểm cursor khớp số entry đã ghi liên tục. Dữ liệu lệch cần kiểm tra, không tự bỏ qua hay đặt cursor mới.
- Bản ghi không giải mã được giữ ở trạng thái quarantine và đếm lỗi. Lỗi mạng/chữ ký/proof/giao dịch không được coi là một batch thành công.

## Phạm vi kiểm chứng mật mã và thời gian

Live kiểm chữ ký STH; khi cây lớn hơn đầu cây đã lưu, kiểm consistency proof theo [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962.html). Mỗi leaf tạo cảnh báo live phải có inclusion proof được kiểm trước commit. Có thêm một leaf đại diện khi lô không tạo cảnh báo. Không suy rộng proof của leaf đại diện sang mọi leaf khác.

Bản replay kế thừa proof mẫu của snapshot, không gọi mạng tải thêm. Một số cảnh báo trong bản lưu không có proof riêng; giao diện hiển thị rõ điều đó. Không xác minh chuỗi tin cậy TLS, nội dung website, chữ ký riêng của danh mục log hoặc gossip giữa các monitor.

`received_at_utc` là lúc nhận lô hoặc bắt đầu phát lại, `scored_at_utc` là lúc tính xong điểm; `first_seen_at` được đặt trong giao dịch sẽ commit. Cảnh báo chỉ đọc được sau commit. Các mốc này không phải thời điểm cấp chứng thư, thời điểm bắt đầu tấn công hay thời gian gửi thông báo bên ngoài. Phát lại luôn giữ ngày tải gốc ở trường riêng.

## Code cần đọc và lệnh dòng lệnh

| Tệp | Trách nhiệm |
|---|---|
| `ct_monitor.py` | Dùng lại chuẩn hóa/scoring, điều phối replay/live và worker |
| `ct_monitor_sources.py` | API có giới hạn, lưu phản hồi/metadata, kiểm nguồn replay |
| `ct_monitor_store.py` | SQLite, giao dịch/cursor, chống trùng, trạng thái và export |
| `ct_consistency.py` | Kiểm quan hệ append-only giữa hai đầu cây |
| `ct_monitor_http.py` | Nối API local với service, không chứa scoring mới |
| `web/monitor.js` | Làm mới bảng, xem hồ sơ và lưu trạng thái công việc |

```powershell
.\.venv\Scripts\python.exe -X utf8 .\21_ct_monitor.py replay --once
.\.venv\Scripts\python.exe -X utf8 .\21_ct_monitor.py replay
.\.venv\Scripts\python.exe -X utf8 .\21_ct_monitor.py status --mode replay
.\.venv\Scripts\python.exe -X utf8 .\21_ct_monitor.py live --once
.\.venv\Scripts\python.exe -X utf8 .\21_ct_monitor.py export --mode replay
```

CLI và UI dùng chung database mặc định. Chỉ chạy một worker cho mỗi database; dừng worker kia trước khi bắt đầu. Dùng `--directory <thư-mục>` cho một bộ trạng thái khác. Tệp xuất JSON có checksum kèm theo, không chứa ghi chú riêng và không tạo nhãn nghiên cứu.
