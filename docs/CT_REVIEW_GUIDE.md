# Hướng dẫn duyệt nhóm tên miền CT

Phiếu này chuẩn bị dữ liệu cho người duyệt thật. Hiện chưa có nhãn hoặc người duyệt được gán. Hai tệp A/B là hai bản phiếu trống, không phải bằng chứng đã có hai người đánh giá.

## Câu hỏi cần đánh giá

Với thương hiệu được chỉ định, các tên trong nhóm có quan hệ **look-alike về cách viết hoặc cấu trúc** hay không? Việc duyệt này không xác nhận website là phishing, không xác định chủ ý và không đánh giá toàn bộ nội dung website.

Mỗi `case_id` tương ứng một cặp `(brand, registered_domain)` theo PSL đã đóng băng. Các phương án xếp nhóm bằng điểm lớn nhất của những hostname được phương án đó gán vào nhóm. Phiếu chọn hợp của 50 nhóm đứng đầu mỗi phương án, không dùng ngưỡng 0,8 để cắt mẫu. Mẫu này dùng so sánh ngân sách top-k, không đại diện cho toàn bộ CT hoặc Internet.

`case_host_count` đếm toàn bộ tên ứng viên quan sát được dưới tên miền theo PSL đó, kể cả tên mà phương án khác gán cho thương hiệu khác. Dùng cùng một danh sách này khi đánh giá cho mọi phương án để tránh nhãn phụ thuộc thuật toán.

## Cách đọc các tệp

- `cases.csv`: danh sách hồ sơ, thương hiệu được hỏi và một vài hostname đại diện để tìm nhanh.
- `case_hosts.csv`: toàn bộ hostname của từng hồ sơ. Cờ exact và wildcard được giữ riêng; quan sát wildcard không chứng minh đã thấy một hostname cụ thể hay chứng thư bao phủ tên gốc.
- `CT_candidate_sources.csv`: từng quan sát, nhà vận hành, leaf index, thời điểm CT, tên DNS gốc, URL API và checksum phản hồi đã lưu. Không cần truy cập website ứng viên.
- `group_rankings.csv`: thứ tự nhóm của từng phương án, điểm lớn nhất, số host trong nhóm do phương án gán và hồ sơ nào nằm trong hợp mẫu.
- `reviewer_A.csv`, `reviewer_B.csv`: phiếu điền độc lập. Các cột `label`, `reviewer_id`, `evidence`, `notes` ban đầu đều để trống.

Hostname đại diện chỉ hỗ trợ điều hướng. Một nhãn dương cần chỉ rõ ít nhất một hostname và cách nó giống thương hiệu trong `notes`. Muốn kết luận âm cho cả nhóm, cần xem toàn bộ roster; nếu nhóm quá lớn, chưa kiểm tra đủ hoặc thiếu ngữ cảnh thì dùng `uncertain`, không coi những tên chưa xem là âm.

## Nhãn được dùng

| Nhãn | Tiêu chí và căn cứ cần ghi |
|---|---|
| `look_alike` | Ít nhất một hostname trong roster có cách viết/hiển thị/cấu trúc dễ gợi thương hiệu được chỉ định. Ghi hostname, phần đăng ký/nhãn phụ và dấu hiệu cụ thể. Không suy ra hành vi độc hại. |
| `benign_reference` | Có bằng chứng công khai về ngữ cảnh tham chiếu thương hiệu hợp lệ. Ghi tài liệu của tổ chức/dịch vụ có thẩm quyền; điểm cao tự nó không phải bằng chứng. |
| `lexical_collision` | Sau khi xem đủ roster và ngữ cảnh, độ giống đến từ từ thông dụng hoặc trùng hợp; ghi lý do. Không dùng nhãn này chỉ vì hồ sơ vắng trong PhishTank. |
| `verified_official` | Có nguồn chính thức xác nhận mối liên hệ tên miền–thương hiệu. Danh mục có thể thiếu miền chính thức; cần ghi URL và trích ý căn cứ. Không tự thêm miền mới vào kết quả đã đóng băng. |
| `uncertain` | Chưa đủ căn cứ, chưa xem hết nhóm hoặc có tín hiệu xung đột. Giữ là thiếu nhãn cho metric, không đổi thành âm. |

Các nhãn ngữ cảnh âm cần căn cứ phù hợp; không tự tuyên bố false positive từ việc không thấy trong một feed. Nếu một nhóm có cả tên có quan hệ look-alike và tên có ngữ cảnh hợp lệ, ghi rõ các tên và căn cứ, chọn `uncertain` khi chưa thống nhất được quy tắc nhóm.

## Hai lượt duyệt độc lập

1. Bố trí hai người thực sự khác nhau; mỗi người có mã `reviewer_id` thống nhất. A/B là mã phiếu, không thay thế việc xác định người.
2. Mỗi người tự xem cùng gói dữ liệu và hướng dẫn trước khi trao đổi nhãn. Không sao chép nhãn, không xem câu trả lời người kia trước khi nộp.
3. Điền một nhãn trong bảng trên, `reviewer_id`, nguồn bằng chứng trong `evidence` và lập luận/hostname trong `notes`. Với `uncertain`, nêu phần còn thiếu.
4. Giữ lại hai tệp gốc. Bất đồng cần bước đối chiếu riêng và lưu lý do; không ghi đè âm thầm phiếu ban đầu.
5. AI có thể hỗ trợ giải thích chuỗi hoặc tìm tài liệu, nhưng hai vai AI không được tính thành hai người độc lập. Ghi nhận hỗ trợ nếu có; không điền nhận định AI như phiếu người thật.

Chỉ dùng dữ liệu công khai đã lưu và tài liệu chính thức để xem xét. Không mở tự động URL ứng viên, đăng nhập vào website nghi vấn, quét cổng hoặc thử tấn công. Bằng chứng có thể dẫn tới nguồn tổ chức chính thức và phản hồi CT được lưu; giữ URL phishing gốc trong kho nguồn, không phát tán thành liên kết thao tác.

## Đọc metric sau khi có phiếu

Hiện `precision_at_k` và nDCG dùng nhãn người đều chưa tính. Chưa có phiếu, một phiếu, bất đồng hoặc `uncertain` vẫn là chưa biết; không tự điền 0 và không dùng điểm thuật toán để tạo ground truth.

Nếu sau này quy ước relevance là `look_alike`, đó là precision@k về quan hệ tên miền–thương hiệu trong mẫu top-k, không phải precision phát hiện phishing. Chỉ tính khi phạm vi nhãn và xử lý thiếu nhãn đã được chốt; báo số hồ sơ thiếu và số người đã duyệt. Đồng thuận lexical vẫn không xác minh ý định hoặc website độc hại.

Khi chọn ngưỡng hoặc sửa chính sách sau khi xem các hồ sơ này, coi đây là dữ liệu phát triển. Đánh giá cuối cần một tập giữ lại hoặc snapshot thời gian khác, cùng quy tắc đã chốt.
