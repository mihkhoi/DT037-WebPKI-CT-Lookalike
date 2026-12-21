# Câu hỏi nghiên cứu, phương pháp và phạm vi đánh giá

## Câu hỏi và giả thuyết

- **RQ1:** Khi giới hạn số nhóm cần duyệt ở k=10,25,50, việc thêm Unicode/nhãn phụ có cải thiện quan hệ tên miền–thương hiệu được người đánh giá xác nhận so với B0 không? **H1:** B2 có precision@k/nDCG tốt hơn B0 trong hợp mẫu đã chốt. Chưa đủ nhãn để chấp nhận/bác bỏ H1.
- **RQ2:** Nhánh Unicode và nhãn phụ thay đổi định tuyến thương hiệu như thế nào? **H2:** B1_U và B1_S tạo thay đổi khác nhau; cần báo cả ca được và ca mất. Tập tham chiếu PhishTank hiện chỉ hỗ trợ kết luận về đối chiếu thương hiệu nguồn, không phải mọi dạng look-alike.
- **RQ3:** Pipeline có thể tái tạo quyết định và truy ngược dữ liệu nguồn với chi phí nào? **H3:** Ba lượt chấm cùng đầu vào cho cùng điểm/thứ tự; mọi hình có bảng nguồn và checksum; thời gian xử lý/replay được đo với mốc bắt đầu/kết thúc cụ thể.

Đối tượng đánh giá: hostname quan sát trong các log đã chọn, nhóm `(thương hiệu, tên miền theo PSL)` và hồ sơ URL có thương hiệu do PhishTank ghi. Không dùng vắng mặt trong PhishTank làm nhãn âm của CT. Quy tắc và các snapshot hiện đã được xem trong quá trình phát triển; không gọi chúng là test mù.

## Chuẩn hóa và điểm

IDNA tạo A-label ASCII và U-label Unicode nhất quán. PSL đóng băng (gồm PRIVATE) xác định ranh giới tenant/miền. Wildcard có danh tính quan sát riêng; bỏ `*.` chỉ phục vụ so sánh, không chứng minh đã thấy một hostname cụ thể. Dấu chấm xác định ranh giới khi kiểm danh mục.

Với nhãn đăng ký `x` và nhãn thương hiệu `b`, B0 dùng Levenshtein normalized similarity trong RapidFuzz: `1 - distance(x,b)/max(len(x),len(b))` với trọng số mặc định. B1 lấy `max(Levenshtein, JaroWinkler(prefix_weight=0.1))`. B1_U áp dụng hai phép đo trên skeleton. B1_S lấy max của B1 và tín hiệu 1 nếu một nhãn phụ ASCII bằng toàn bộ nhãn thương hiệu. B2 dùng nhánh Unicode của cả phần đăng ký và nhãn phụ.

Skeleton của nguyên mẫu: `NFD(casefold) → ánh xạ một lượt từ bảng confusables đã đóng băng → NFD`. Không tuyên bố triển khai đầy đủ UTS #39. Dữ liệu mapping Unicode và phiên bản Unicode của Python được ghi riêng. Skeleton dùng so sánh, không thay danh tính DNS hay kiểm quyền sở hữu.

Mỗi phương án chọn thương hiệu có điểm lớn nhất, xử lý hòa theo thứ tự đã ghi trong code. Nhóm duyệt xếp bằng điểm lớn nhất của hostname trong nhóm; hòa theo tên miền rồi thương hiệu. Ngưỡng hàng đợi 0,8 là mốc minh họa cố định, chưa được tối ưu; mẫu người duyệt là hợp top 50 từng phương án, không cắt ở 0,8.

## Metric và dữ liệu thiếu

- **Workload:** số hostname và nhóm được xếp cần xem xét. Số cảnh báo tăng không đồng nghĩa chất lượng tăng.
- **Đối chiếu nguồn:** 544 cặp hostname–thương hiệu nguồn; báo tỷ lệ khớp thương hiệu và khớp + vào hàng đợi. Đây không phải Accuracy/Recall phishing. CI bootstrap 1.000 lần theo 470 cụm tên miền, seed 20261210.
- **Truy hồi thương hiệu:** 466 hostname có nguồn mục tiêu nhất quán trong snapshot; P@k/nDCG cho 8 thương hiệu có tham chiếu. Hai thương hiệu không có tham chiếu là NA. Đánh giá này không thay precision cảnh báo CT.
- **Người duyệt CT:** relevance=1 khi hai phiếu cùng `look_alike`, relevance=0 khi cùng một loại ngữ cảnh âm đã có căn cứ. Thiếu một phiếu, `uncertain` hay bất đồng là chưa biết. Hai nhãn âm khác loại vẫn cần giải quyết bất đồng.
- **Precision@k:** số nhóm relevance=1 chia số vị trí thực có trong top-k. Chỉ xuất điểm khi toàn bộ top-k đã giải quyết. Nếu còn m nhãn thiếu, xuất khoảng xác định từ `hits/k` tới `(hits+m)/k`; đây không phải CI.
- **nDCG:** DCG dùng `sum(relevance_i/log2(i+1))`; IDCG dựng từ số dương trong **hợp mẫu top-50 đã đóng băng**. Chỉ tính khi toàn bộ hợp mẫu đã giải quyết; không diễn giải thành nDCG trên toàn Internet.
- **False positive categories:** các nhãn ngữ cảnh âm trong top-k đã có căn cứ; tách hồ sơ bất đồng/thiếu, không đưa chúng vào âm.
- **Độ trễ:** mốc nhận đủ phản hồi → tính xong năm điểm là độ trễ quyết định quan sát. Có thêm thời gian tới proof đại diện sẵn sàng. Replay đo từ lúc đưa tên đã lưu vào chuẩn hóa tới quyết định cục bộ. Chưa có cảnh báo B2 trong phiên polling nên live alert latency chưa xác định; không suy ra thời điểm tấn công.

CI người duyệt (khi đủ nhãn) dùng bootstrap nhóm tên miền trong top-k đã chọn, 1.000 lần, seed 20261211. Đây là mô tả biến thiên trong mẫu điều kiện; không bao gồm mọi thiên lệch chọn mẫu hoặc bất đồng người duyệt. Cohen kappa chỉ mô tả hai nhãn nhị phân chắc chắn; khi một lớp duy nhất làm mẫu số suy biến thì để NA.

## Leakage, mất cân bằng và đánh giá tiếp theo

Tách nguồn chuẩn hóa khỏi phiếu nhãn. Không sửa danh mục/ngưỡng bằng kết quả test. Tách theo nhóm tên miền để tránh nhiều host cùng tenant nằm hai tập; giữ các biến thể A-label/U-label/case/wildcard và cùng leaf trong cùng phạm vi. Cấu hình cả PRIVATE của PSL vì các dịch vụ hosting có ranh giới tenant riêng.

Tập tham chiếu hiện chỉ gồm URL PhishTank có thương hiệu phù hợp danh mục; có thiên lệch nguồn/nhãn và không phải mẫu âm–dương cân bằng tự nhiên. Không lấy Accuracy làm tiêu chí tổng hợp. Tập CT chỉ 3 nhà vận hành, có lịch sử Google readonly, không đại diện toàn bộ WebPKI.

Đánh giá độc lập tiếp theo cần khóa mã/danh mục/ngưỡng trước khi thu snapshot thời gian mới, ghi hash giao thức trước lần thu, loại trùng theo log+leaf, hostname chuẩn hóa và miền theo PSL với dữ liệu phát triển. Nhãn mới do người thật duyệt mù điểm. Hiện chưa có kết quả test độc lập; không đặt nhãn “holdout” cho dữ liệu đã xem chỉ vì chia ngẫu nhiên sau đó.

## Threat model và ranh giới tin cậy

Nguồn API/JSON, certificate ASN.1, DNS SAN và URL báo cáo đều là dữ liệu không tin cậy. Các phép giải mã phải kiểm độ dài, kiểu bản ghi, IDNA, ranh giới tên miền, checksum; negative tests có sửa leaf/root/path, mảng thiếu, nhập URL thay DNS và nhãn lỗi. Không chạy script hoặc mở URL chứa trong dữ liệu.

Máy chủ duyệt chỉ bind 127.0.0.1; kiểm Host/Origin/CSRF và kích thước JSON; không có đường dẫn tải file tùy ý. JavaScript hiển thị dữ liệu bằng textContent; URL nghi vấn là văn bản. Đây là công cụ một máy có quy trình người duyệt hợp tác, chưa có tài khoản/xác thực độc lập cho nhiều người qua mạng. Mã reviewer là tự khai, không phải bằng chứng danh tính.

Phiếu và ghi chú có thể chứa thông tin cá nhân; lưu ngoài các snapshot, không ghi nội dung vào request log và không đưa vào gói nộp mặc định. Audit chain phát hiện bất nhất file/lịch sử, không chống được người có toàn quyền máy cố ý viết lại cả chuỗi. Không có hoạt động quét cổng, đăng nhập hoặc tấn công mục tiêu.

## Tiêu chí thành công đã chốt cho phần nguyên mẫu

Pipeline chạy từ snapshot, baseline có đối chiếu hồi quy, ba lượt chấm điểm xác định; có biến thể và ablation; mỗi kết quả có cấu hình/nguồn/hash; demo không cần mạng và không sửa dữ liệu nghiên cứu; thiếu nhãn được phản ánh đúng. Thành công về chất lượng cảnh báo cần người duyệt và dữ liệu độc lập, hiện chưa được xác nhận.
