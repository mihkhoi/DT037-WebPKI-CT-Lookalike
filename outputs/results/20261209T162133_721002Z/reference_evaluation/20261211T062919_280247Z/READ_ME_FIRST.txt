DT037 — ĐỌC KẾT QUẢ ĐÁNH GIÁ THAM CHIẾU

Đây là phân tích khám phá trên snapshot phát triển đã xem; chưa phải đánh giá held-out hay độ chính xác phishing ngoài thực địa.
Nhãn PhishTank mô tả URL được nguồn ghi nhận. Một hostname có thể phục vụ nhiều URL hoặc nhiều thương hiệu bị nhắm tới.

PHẠM VI VÀ DỮ LIỆU
{
  "source_url_records": 42164,
  "normalized_url_records": 42081,
  "excluded_url_records": 83,
  "all_normalized_hosts": 15668,
  "raw_known_target_url_records": 760,
  "known_target_url_records": 757,
  "excluded_known_target_url_records": 3,
  "known_target_pairs": 544,
  "known_target_hosts": 521,
  "known_target_registered_clusters": 470,
  "strict_retrieval_hosts": 466,
  "strict_registered_clusters": 425,
  "multi_in_scope_target_hosts": 13,
  "known_hosts_with_unmapped_reports": 54,
  "catalogue_matched_known_reference_hosts": 12,
  "catalogue_matched_known_reference_pairs": 21,
  "strict_catalogue_hosts": 3,
  "url_records_by_brand": {
    "Google": 42,
    "Microsoft": 217,
    "PayPal": 39,
    "Apple": 32,
    "GitHub": 0,
    "Amazon": 286,
    "Netflix": 55,
    "Spotify": 0,
    "Dropbox": 17,
    "Adobe": 69
  },
  "pairs_by_brand": {
    "Google": 29,
    "Microsoft": 174,
    "PayPal": 26,
    "Apple": 27,
    "GitHub": 0,
    "Amazon": 182,
    "Netflix": 49,
    "Spotify": 0,
    "Dropbox": 4,
    "Adobe": 53
  },
  "strict_hosts_by_brand": {
    "Google": 20,
    "Microsoft": 149,
    "PayPal": 19,
    "Apple": 24,
    "GitHub": 0,
    "Amazon": 168,
    "Netflix": 41,
    "Spotify": 0,
    "Dropbox": 3,
    "Adobe": 42
  }
}

TỶ LỆ ĐỐI CHIẾU THƯƠNG HIỆU
policy | đúng thương hiệu nguồn | đúng thương hiệu và vào hàng đợi | mẫu số
B0 | 83/544 (15.26%) | 2/544 (0.37%) | cặp hostname–thương hiệu nguồn
B1 | 82/544 (15.07%) | 17/544 (3.12%) | cặp hostname–thương hiệu nguồn
B1_U | 104/544 (19.12%) | 20/544 (3.68%) | cặp hostname–thương hiệu nguồn
B1_S | 85/544 (15.62%) | 20/544 (3.68%) | cặp hostname–thương hiệu nguồn
B2 | 107/544 (19.67%) | 23/544 (4.23%) | cặp hostname–thương hiệu nguồn

CI trong reference_policy_metrics.csv là bootstrap 1.000 lần theo nhóm tên miền, seed 20261210. Đây là biến thiên trong tập tham chiếu hiện tại, không xác nhận khả năng tổng quát hóa.
Các cặp bị lọc do danh mục và hostname có nhiều thương hiệu vẫn nằm trong mẫu số chính. raw_url_reference_results.csv giữ cả hồ sơ bị loại ở bước chuẩn hóa.
Sai khác thương hiệu nguồn không đồng nghĩa với cảnh báo phishing nhầm. routing_error_categories.csv phân tích lỗi định tuyến thương hiệu của mô hình.

P@k VÀ nDCG
target_retrieval_metrics.csv đánh giá truy hồi thương hiệu trong nhóm hostname mà tất cả hồ sơ hiện có cùng chỉ một thương hiệu thuộc danh mục.
Đó là nhóm nhất quán trong snapshot, không chứng minh mọi URL hoặc URL tương lai trên hostname có cùng thương hiệu.
Mỗi thương hiệu là một truy vấn. Mức liên quan lấy từ thương hiệu do nguồn ghi nhận, không lấy từ điểm mô hình.
GitHub và Spotify không có tham chiếu phù hợp: để trống/NA, macro chỉ gồm 8 truy vấn có nguồn. Số mẫu dương, prevalence và trần P@k có ở từng dòng.
precision_tie_low/high là khoảng biến động khi đổi thứ tự các điểm bằng nhau tại ranh giới k, không phải confidence interval.
Các chỉ số này KHÔNG phải precision@k của cảnh báo CT hoặc độ chính xác phát hiện phishing.

CẢNH BÁO CT VÀ PHIẾU DUYỆT
{
  "cases": 94,
  "case_host_rows": 528,
  "source_observation_rows": 672,
  "labels_filled": 0,
  "reviewer_ids_filled": 0,
  "independent_human_review_complete": false,
  "precision_at_k": null,
  "ndcg_with_human_labels": null,
  "per_policy_selected_groups": {
    "B0": 50,
    "B1": 50,
    "B1_U": 50,
    "B1_S": 50,
    "B2": 50
  },
  "limitations": [
    "A top-ranked union sample is not representative of all CT or the Internet.",
    "Representative hosts are navigation aids; negative group judgments require full-roster review or uncertain.",
    "AI simulations are not two independent human reviewers.",
    "No labels, phishing verdicts or false-positive claims have been generated."
  ]
}
review_packet/reviewer_A.csv và reviewer_B.csv còn trống. Cần người duyệt thực sự; không tạo hai người bằng AI hoặc dùng điểm mô hình làm nhãn.
CT_field_metrics.json giữ null cho các chỉ số cần nhãn. Không dùng 0 hoặc 100% thay cho thiếu dữ liệu.
Chưa có time-to-alert từ phép đánh giá batch này. Sẽ cần phép đo vận hành riêng có mốc thời gian rõ ràng.

TỆP CẦN MỞ
reference_policy_metrics.csv: số đếm và CI; paired_policy_differences.csv: chênh lệch ghép cặp.
reference_pair_predictions.csv: từng trường hợp; source_flow.csv: luồng dữ liệu và hồ sơ không dùng được.
target_retrieval_macro.csv và target_retrieval_metrics.csv: truy hồi thương hiệu; *_confusion.png: ma trận định tuyến thương hiệu.
experiment_config.json và artifact_manifest.json: cấu hình, phiên bản và checksum.
