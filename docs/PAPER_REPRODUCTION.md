# Phiếu tái hiện có chọn lọc bài báo tyaf018

Nguồn: Karl Grindal, Milton Mueller, Vagisha Srivastava, *Non-governmental governance of trust on the internet: WebPKI as public good*, Journal of Cybersecurity 11(1), 2025. [DOI 10.1093/cybsec/tyaf018](https://doi.org/10.1093/cybsec/tyaf018). PDF 16 trang tại `paper_replication/sources/tyaf018.pdf`, SHA-256 `0d659b925097543548ce198371e29ac1d9e4c63801fdc5066a78281deb1af4b7`. Giấy phép in trong PDF là CC BY-NC 4.0; lưu tác giả và nguồn khi dùng lại.

## Mục đích và phương pháp

Bài báo phân tích cách CA, trình duyệt/hệ điều hành và những bên liên quan cùng tạo ra cơ chế xác thực WebPKI như một hàng hóa công. Ba bước phân tích thể chế: xác định hàng hóa công; phân tích nhóm lợi ích và quan hệ phụ thuộc; phân tích quy tắc phối hợp đã được chấp thuận và áp dụng. Tác giả không xây mô hình cân bằng toán học hoặc detector look-alike.

Trang 3 mô tả kết hợp biên bản họp công khai, lịch sử tổ chức, phỏng vấn bán cấu trúc, biểu quyết, đo thị phần CA và đối chiếu root store. Phỏng vấn gồm 10 người tham gia tích cực, chọn có chủ đích. Mục tiêu dữ liệu là hỗ trợ phân tích thể chế.

## Dữ liệu và kết quả mục tiêu

| Thành phần | Vị trí PDF | Bài báo công bố | Phạm vi trong bản tự làm |
|---|---|---|---|
| Biên bản/nhân sự | tr.3, tr.8 | 564 cá nhân trong mô tả thu thập; 553 người, 123 tổ chức, 369 biên bản sau xử lý | Giải thích; chưa tái thu và làm sạch toàn bộ |
| Phỏng vấn | tr.3 | 10 cuộc, chọn có chủ đích | Không dựng lại dữ liệu phỏng vấn |
| Đo chứng thư CommonCrawl | tr.5–6 | 1 triệu URL lấy mẫu; 487.476 phản hồi chứng thư; timeout 10 giây | Đọc phương pháp/kết quả công bố; không truy cập một triệu mục tiêu |
| Biểu quyết | Table 2, tr.12 | 209 xét; 186 đủ quorum; ma trận 167/7/8/4, 167 thông qua | Tái tính quy tắc trên 10 thông báo công khai, lưu HTML và checksum |
| CT và giám sát | tr.10–13 | CT hỗ trợ quan sát/giám sát trong hệ sinh thái WebPKI | Động cơ cho phần phát triển kỹ thuật riêng |
| Dữ liệu bổ sung | tr.14 | Có thông báo supplementary data trực tuyến | Chưa xác minh đầy đủ toàn bộ supplement, không tuyên bố đã sử dụng |

Trang 12 và Table 2 đã được đối chiếu trực quan với PDF nguồn. Các giá trị xuất vào `table2.csv` là bản chép số liệu tổng hợp công bố, không phải kết quả tái thu toàn bộ raw ballots.

## Phần được chạy lại

Mười thông báo CA/Browser Forum thuộc tháng 2–8/2016, chọn thuận tiện từ công việc giữa kỳ trước; nguồn được tải ngày 09/11/2026, ghi trong `sources_manifest.json`. Khi tích hợp ngày 11/12/2026, chương trình kiểm lại từng HTML và PDF, không sửa mốc tải thành ngày tích hợp.

Với mỗi ballot:

1. Khối CA đạt nếu có phiếu YES/NO và `3 × YES >= 2 × (YES + NO)`.
2. Khối trình duyệt đạt nếu `YES > NO`.
3. Thông qua khi cả hai khối đạt và ballot đủ quorum.
4. Phiếu trắng được lưu, không đưa vào mẫu số YES+NO. Quorum là trạng thái chép từ thông báo; chưa tái dựng lịch sử toàn bộ thành viên để tính lại mẫu số quorum.
5. Tính lại kết quả phải khớp thông báo công bố. Chỉ ballot đủ quorum vào ma trận.

Đầu ra: **10 thông báo; 9 đủ quorum; ma trận 7/1/1/0**. Ballot 167 không đủ quorum dù hai khối đạt tỷ lệ; ballot 170 không đạt đa số trình duyệt. Ba lượt chạy là kiểm tính xác định của cùng phép tính, không phải ba bộ dữ liệu độc lập.

## Hạn chế và các điểm cần kiểm chứng

Phân biệt nhận định do tác giả nêu với giới hạn do đồ án quan sát:

1. **Tác giả nêu, tr.14:** phạm vi tập trung WebPKI, cần nghiên cứu khả năng áp dụng sang lĩnh vực khác.
2. **Thiết kế dữ liệu, tr.3:** 10 cuộc phỏng vấn có chủ đích thiên về người hoạt động tích cực; không đại diện ngẫu nhiên toàn bộ hệ sinh thái.
3. **Thiết kế đo, tr.5:** URL không phản hồi và timeout có thể gây thiên lệch cho phân bố chứng thư được quan sát; đồ án không tái đo để xác định mức ảnh hưởng.
4. **Tác giả nêu, tr.14:** quan hệ đại diện CA–chủ website và trình duyệt/OS–người dùng cần nghiên cứu sâu hơn.
5. **Tác giả nêu, tr.14:** tác động của tập trung trình duyệt/OS và Let’s Encrypt tới khả năng chống chịu chưa được giải quyết đầy đủ.
6. **Điểm tái lập do đồ án nhận diện:** 564 người trong mô tả thu và 553 người trong kết quả làm sạch cần có quy tắc xử lý chi tiết để tái dựng chính xác.
7. **Giới hạn phần tái hiện:** 10 ballot năm 2016 không thay 209 ballot toàn giai đoạn; trường quorum chưa được tính lại từ lịch sử thành viên.
8. **Giới hạn kết nối đề tài:** Table 2 không đo độ chính xác phát hiện domain; không dùng B2 để tuyên bố cải thiện chỉ số của tác giả.

## Đóng góp riêng và cách mô tả

Đồ án phát triển công cụ quan sát CT, chuẩn hóa tên theo IDNA/PSL, so sánh năm quy tắc, lưu lý do và nguồn, hỗ trợ người duyệt. Phần bổ sung Unicode/nhãn phụ là biến thể kỹ thuật của baseline do đồ án đặt ra. Đánh giá tham chiếu PhishTank, độ ổn định, ablation và chi phí bổ sung bằng chứng về nguyên mẫu trong phạm vi dữ liệu đã lưu; không phải kiểm định vượt nghiên cứu thể chế của bài báo.
