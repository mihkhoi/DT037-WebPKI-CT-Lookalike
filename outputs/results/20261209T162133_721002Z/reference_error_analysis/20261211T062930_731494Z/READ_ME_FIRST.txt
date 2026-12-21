DT037 — GIẢI THÍCH PHÂN TÍCH LỖI

B1 → B2: thêm 40 cặp khớp thương hiệu nguồn, mất 15 cặp; tăng ròng 25 cặp.
Đây là đối chiếu thương hiệu do nguồn ghi cho URL, chưa phải đúng/sai giả mạo của hostname.
Bảng all_gained_and_lost_references.csv giữ toàn bộ trường hợp tăng và giảm, không chọn riêng ví dụ thuận lợi.

VỊ TRÍ TOKEN
Các nhóm dùng nhãn đăng ký/nhãn phụ ở dạng ASCII hoặc skeleton và token thương hiệu chính trong danh mục.
Nếu không thấy token ở hostname nhưng thấy trong path/query/fragment của ít nhất một URL nguồn thì cặp vào url_remainder_token_only.
Không có token nguyên vẹn không đồng nghĩa không look-alike: lỗi gõ, từ thay thế hoặc tên sản phẩm có thể vẫn gây nhầm.
Có token cũng không xác nhận mạo danh hoặc quan hệ sở hữu. Đây là chẩn đoán sau thực nghiệm, không tạo nhãn và không đổi điểm mô hình.
Nội dung path/query/fragment được xử lý tại máy và không xuất trong bảng chẩn đoán. Không website ứng viên nào được truy cập.

UNICODE VÀ ASCII
policy_transition_counts.csv tách all/IDN/ASCII. Skeleton có thể đổi cả chữ ASCII, ví dụ m thành rn; thay đổi ở phương án U không tự chứng minh đã tìm thêm một domain đồng hình IDN.
Trong 544 cặp có thương hiệu nguồn phù hợp, không có hostname IDN. Hiệu ứng U ở tập tham chiếu này nằm trên chuỗi ASCII sau ánh xạ skeleton, chưa chứng minh hiệu quả phát hiện domain IDN đồng hình.
Các snapshot đã dùng để khám phá: không sửa quy tắc theo kết quả này rồi gọi cùng dữ liệu là test độc lập.
