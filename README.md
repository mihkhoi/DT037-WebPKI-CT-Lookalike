# DT037 — Giám sát chứng thư WebPKI và phát hiện domain look-alike

- **Repository GitHub:** https://github.com/mihkhoi/DT037-WebPKI-CT-Lookalike
- **Môn học:** An toàn và Bảo mật Hệ thống Thông tin — Đề tài DT037
- **Sinh viên thực hiện:** Đinh Ngọc Minh Khôi (`1150080140`, lớp `11_ĐH_CNPM2`)

Thư mục này là bản tự làm DT037: dữ liệu công khai đóng băng (Certificate Transparency, PhishTank, Public Suffix List, Unicode confusables 18.0.0), năm quy tắc xếp hạng minh bạch (`B0`, `B1`, `B1_U`, `B1_S`, `B2`), đánh giá tham chiếu, phân tích lỗi, bằng chứng mật mã CT (STH, inclusion/consistency proof), giao diện duyệt & giám sát cục bộ, và tái hiện có chọn lọc quy tắc biểu quyết CA/Browser Forum trong bài báo nền (`DOI: 10.1093/cybsec/tyaf018`). Chất lượng CT cần nhãn người thật vẫn giữ nguyên trạng thái `NA`; không tạo ground truth từ điểm thuật toán.

## Cài đặt và chạy nhanh

Yêu cầu: **Python 3.14** trên Windows (PowerShell tại thư mục gốc repository):

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
```

Các lệnh chính:

```powershell
.\run-demo.cmd                                                        # Mở giao diện cục bộ tại http://127.0.0.1:8037 (không cần mạng)
.\.venv\Scripts\python.exe -X utf8 -m unittest discover -s tests -v   # Chạy 126 kiểm thử tự động
.\run-analysis.cmd                                                    # Tái chạy phân tích bước 09–12 trên snapshot đóng băng
.\run-final-checks.cmd                                                # Chạy tests, tái hiện bài báo, số đo vận hành và xuất hình/bảng
```

Chi tiết cài đặt máy mới xem thêm [docs/INSTALL.md](docs/INSTALL.md); kịch bản trình bày xem [docs/START_HERE.md](docs/START_HERE.md) và [docs/CT_MONITOR_DEMO.md](docs/CT_MONITOR_DEMO.md).

## Cấu trúc thư mục

| Thư mục / Tệp | Nội dung |
|---|---|
| `01_*.py` – `21_*.py`, `*_utils.py`, `ct_monitor*.py`, `review_*.py` | Toàn bộ mã nguồn thu thập, giải mã RFC 6962, chuẩn hóa IDNA/PSL, chấm điểm `B0`–`B2`, dịch vụ giám sát CT và máy chủ giao diện cục bộ |
| `configs/` | Cấu hình giám sát CT (`ct_monitor.json`), giao thức đánh giá (`reference_evaluation.json`) và bảng alias thương hiệu (`reference_brand_aliases.csv`) |
| `data/` | Danh mục 10 thương hiệu (`brands.csv`), dữ liệu raw đóng băng (CT, PhishTank, PSL, Unicode `confusables.txt`) và bảng dữ liệu đã chuẩn hóa |
| `web/` | Giao diện web cục bộ 4 tab (`index.html`, `app.js`, `monitor.js`, `style.css`) |
| `tests/` | 12 mô-đun kiểm thử đơn vị và tích hợp (126 kiểm thử tự động) |
| `paper_replication/` | Bài báo nền (`tyaf018.pdf`), 10 thông báo ballot năm 2016 của CA/Browser Forum và `sources_manifest.json` |
| `docs/` | Tài liệu cài đặt, kiến trúc mã nguồn, phương pháp/giao thức, hướng dẫn duyệt và kịch bản demo |
| `outputs/for_presentation/20261211T062938_924426Z/` | Bộ 14 hình phân tích PNG, 4 sơ đồ luồng SVG/PNG, 12 bảng kết quả `BANG_01`–`BANG_12`, `NGUON_HINH.csv` và chứng cứ truy vết |
| `outputs/figures/` | Biểu đồ phân bổ CT log theo nhà vận hành |
| `outputs/evidence/` | Gói bằng chứng mật mã CT (`experiment_flow` và `dataflow`) kèm chữ ký STH, inclusion proof và checksum |
| `outputs/monitor_verification/20261211T061835_888059Z/` | Ảnh chụp giao diện kiểm chứng vận hành, `verification.json` và tệp xuất công khai |
| `outputs/notebooklm_final_20261211/notebooklm_final/` | Bộ slide thuyết trình cuối kỳ (`DT037_NotebookLM_30_slide_CHOT.pptx`) |

**Bắt đầu:** đọc [hướng dẫn hiểu bài và demo](docs/START_HERE.md), chạy `run-demo.cmd`, mở `http://127.0.0.1:8037`. Giao diện dùng snapshot, không cần mạng. `15_review_ui.py --prospective` mở 111 hồ sơ của tập mới với kho phiếu riêng; mặc định là 94 hồ sơ development.

**Mới: cảnh báo CT và cursor bền vững.** Tab **04 · Cảnh báo CT** phát lại bản CT thật hoặc đọc các API CT usable, đưa tên đạt quy tắc B2 vào hàng đợi, giữ vị trí đọc tiếp và trạng thái sau khi dừng/mở lại. Xem [kịch bản demo từng bước](docs/CT_MONITOR_DEMO.md). Năm phương án và ngưỡng nghiên cứu giữ nguyên; ghi chú/trạng thái hàng đợi không trở thành nhãn A/B. Chế độ API cần mạng và chỉ chạy khi bạn bấm bắt đầu.

**Máy mới:** xem [cài đặt từ đầu](docs/INSTALL.md). **Đọc code:** xem [bản đồ mô-đun](docs/CODE_GUIDE.md), [phương pháp/threat model](docs/METHOD_AND_PROTOCOL.md), [phiếu paper](docs/PAPER_REPRODUCTION.md), [nguồn dữ liệu](docs/DATA_SOURCES.md). Bước 15–20 là các lệnh ngắn; xử lý đặt trong mô-đun có tên theo chức năng.

`run-analysis.cmd` chạy lại 09–12. `run-final-checks.cmd` chạy tests, trạng thái nhãn, paper và số đo vận hành rồi xuất hình. Hai lệnh không tự thu CT. `20_build_submission.py` đóng gói code, snapshot, kết quả và hướng dẫn kèm checksum. Bước 13/14/19 có mạng được gọi riêng.

Tập mới 11/12/2026: 320 mục CT, 1.020 lượt DNS; sau lọc còn 399 hostname, 118 nhóm miền, 111 hồ sơ hợp top-50 chưa gán nhãn. 621 lượt bị loại với lý do. Giao thức và source tại thời điểm đăng ký được lưu để kiểm hash. A/B là mã phiếu, không chứng minh hai người; cần người thật duyệt độc lập.

## Chạy phần Unicode

Trong PowerShell tại thư mục `dt037-tu-lam`:

```powershell
.\.venv\Scripts\python.exe -X utf8 .\09_compare_unicode.py
```

Lệnh trên tự chạy kiểm thử, sau đó chạy ba tiến trình chấm điểm riêng. Các snapshot CT, PhishTank, danh mục thương hiệu và PSL phải đúng checksum của bước 08. Lần đầu nhập mô-đun Unicode cần tải bảng từ Unicode; khi đã có bản lưu, những lần chạy này dùng lại bản đã kiểm checksum. Chương trình không mở website ứng viên.

Mỗi lần chạy tạo một thư mục phiên mới dưới:

```text
outputs/results/20261209T162133_721002Z/policy_comparison_unicode/
```

`latest.json` trong thư mục này trỏ đến phiên gần nhất. Kết quả ba chính sách của bước 08 nằm riêng ở `policy_comparison`.

Muốn chỉ chạy kiểm thử:

```powershell
.\.venv\Scripts\python.exe -X utf8 -m unittest discover -s tests -v
```

Kiểm thử dùng chuỗi ví dụ trong bộ nhớ, không thêm chúng vào tập dữ liệu. Bộ kiểm thử yêu cầu bảng Unicode đã lưu và chặn việc tải bảng trong lúc nhập mô-đun để kiểm tra.

## Các tệp code cần hiểu

| Tệp | Công việc |
|---|---|
| `01_collect_log_list.py` | Tải danh mục log, lưu nguồn và checksum |
| `02_collect_ct_entries.py` | Tải bản ghi CT theo chỉ số, giữ phản hồi gốc |
| `03_extract_domains.py` | Đọc DNS trong SAN của chứng thư và tiền chứng thư |
| `04_normalize_domains.py`, `domain_utils.py` | IDNA, PSL, wildcard, ranh giới tên miền và truy vết |
| `05_baseline_levenshtein.py` | Baseline B0 đầu tiên |
| `06_collect_phishtank.py` | Tải snapshot PhishTank, trích hostname từ chuỗi URL |
| `07_prepare_phishtank.py` | Chuẩn hóa cùng quy tắc và đối chiếu CT chính xác |
| `scoring_utils.py` | B0, B1 và B1_S |
| `scoring_unicode_utils.py` | Tải/đóng băng bảng Unicode, tạo skeleton, thêm B1_U và B2 |
| `08_compare_policies.py` | Kết quả ba chính sách đã lưu để đối chiếu |
| `09_compare_unicode.py` | Năm chính sách, ba lượt chạy, đối chiếu hồi quy và xuất kết quả |
| `tests/test_scoring_unicode.py` | 15 kiểm thử cho Unicode, ranh giới danh mục và tính nhất quán |
| `10_evaluate_references.py`, `reference_labels.py`, `evaluation_utils.py` | Kiểm nhãn với nguồn gốc, đánh giá thương hiệu và truy hồi trong phạm vi tham chiếu |
| `prepare_ct_review.py` | Gói 94 hồ sơ, hai phiếu người duyệt còn trống, truy vết nguồn CT |
| `11_analyze_reference_errors.py` | Vị trí token và toàn bộ các cặp tăng/giảm đối chiếu thương hiệu |
| `12_export_presentation_assets.py` | Sao chép hình/bảng để làm báo cáo, kèm nguồn và checksum |
| `13_capture_data_flow.py` | Phiên polling có ngân sách, lưu API gốc, kiểm chữ ký STH và proof leaf đại diện |
| `14_build_dataflow_evidence.py`, `ct_evidence_utils.py` | Đọc lại raw snapshot, truy vết ba leaf cũ với proof neo vào root gốc, dựng sơ đồ luồng dữ liệu |

## Năm chính sách

| Tên | Đặc trưng và cách tính |
|---|---|
| B0 | Levenshtein trên nhãn đăng ký ASCII |
| B1 | Giá trị lớn hơn giữa Levenshtein và Jaro–Winkler trên cùng nhãn ASCII |
| B1_U | Hai phép đo trên biểu diễn skeleton của nhãn Unicode |
| B1_S | B1 cùng tín hiệu một nhãn phụ ASCII khớp đầy đủ nhãn thương hiệu |
| B2 | B1_U cùng tín hiệu khớp nhãn phụ sau chuyển Unicode/skeleton |

Điểm cuối là giá trị lớn nhất của các tín hiệu được bật. Nhánh tên miền phụ nhận 1 khi khớp đầy đủ; đây là đặc trưng, không phải xác suất giả mạo. Tên miền đăng ký, A-label và danh tính gốc không bị thay bằng skeleton. Quy tắc khớp danh mục dùng A-label bằng nhau hoặc ranh giới dấu chấm, không dùng skeleton để xác nhận quyền sở hữu.

Biểu diễn Unicode được tính theo `NFD(casefold) → ánh xạ một lượt → NFD`. Đây là đặc trưng so sánh của nguyên mẫu, chưa tuyên bố tuân thủ đầy đủ UTS #39. Phiên bản bảng Unicode và phiên bản `unicodedata` của Python được ghi riêng trong `experiment_config.json`; ở phiên tích hợp đầu tiên tương ứng là 18.0.0 và 16.0.0.

## Dữ liệu và cách đọc kết quả

- CT: 3.072 mục gốc, 5.241 lượt tên DNS, 4.205 tên ứng viên để so khớp. Log Google là mẫu lịch sử chỉ đọc. Các phản hồi và mốc thu nằm trong `data/raw/ct/20261209T162133_721002Z`.
- PhishTank: snapshot 10/12/2026 có 42.164 hồ sơ URL; 42.081 hồ sơ qua quy tắc IDNA/PSL, tương ứng 15.668 hostname. Các hồ sơ bị loại được giữ cùng lý do, không được coi là nhãn nguồn sai.
- Hai snapshot hiện chưa có hostname trùng chính xác giữa hostname PhishTank và tên SAN CT có quan sát không phải wildcard. Mẫu CT vẫn chưa có nhãn xác minh độc lập.
- Danh mục gồm 10 thương hiệu được chọn có chủ đích, kèm URL nguồn; chưa bao quát mọi thương hiệu hoặc mọi tên miền của từng tổ chức.
- Nhãn PhishTank nằm ở mức URL được báo cáo tại mốc nguồn. `Other` là chưa biết thương hiệu; không phải nhãn âm. Một URL phishing có thể nằm trên một hostname quen thuộc hoặc một website bị chiếm quyền.
- `catalog_domain_match` chỉ là quy tắc lọc của nguyên mẫu. Giữ cả điểm thô của các tên này trong CSV; không gán chúng là an toàn.

Tại ngưỡng minh họa 0,8, phiên tích hợp đầu tiên có số hostname vào hàng đợi như sau:

| Tập | B0 | B1 | B1_U | B1_S | B2 |
|---|---:|---:|---:|---:|---:|
| CT | 0 | 28 | 28 | 28 | 28 |
| PhishTank | 20 | 113 | 129 | 119 | 135 |

Đây là số tên được chọn, chưa phải số phát hiện đúng. Trên CT, 28 hostname được gộp thành một nhóm `(thương hiệu, tên miền theo PSL)`, nên không được gọi là 28 vụ tấn công độc lập. Không suy ra phương án chính xác hơn chỉ từ số cảnh báo tăng. Ngưỡng 0,8 là minh họa, chưa được tối ưu trên tập phát triển.

## Tệp kết quả của mỗi phiên

| Tệp | Dùng khi phân tích hoặc làm slide |
|---|---|
| `policy_summary.csv` | Số đếm, trung bình/độ lệch chuẩn thời gian qua các lượt |
| `policy_comparison_unicode.png` | Số hostname vào hàng đợi của năm chính sách |
| `grouped_review_workload.png` | Số nhóm thương hiệu và tên miền cần xem xét |
| `run-1/CT_scores.csv`, `run-1/PhishTank_scores.csv` | Điểm, thương hiệu, thành phần điểm và lý do cho mọi ứng viên |
| `run-1/*_top20_per_policy.csv` | Các hồ sơ đầu bảng sau quy tắc lọc danh mục |
| `changed_cases.csv` | Những tên thay đổi điểm hoặc thương hiệu giữa các biến thể |
| `idn_cases.csv` | Toàn bộ ứng viên IDN ở cả hai tập, không chỉ chọn ví dụ đẹp |
| `catalog_matches.csv` | Các ứng viên khớp danh mục, vẫn giữ điểm để đối chiếu |
| `policy_threshold_counts.csv` | Khối lượng xem xét ở bảy ngưỡng định trước, từng lượt |
| `validation.json`, `tests.log`, `run-*/regression_checks.json` | Kiểm thử, tính xác định và đối chiếu ba chính sách cũ |
| `experiment_config.json`, `artifact_manifest.json` | Cấu hình, phiên bản, checksum mã/đầu vào/đầu ra |

Ba lượt là ba tiến trình riêng trên cùng dữ liệu. Chúng kiểm tra tính xác định và chi phí tính toán; không thay thế cross-validation hay ba mẫu độc lập về chất lượng phát hiện. Thứ tự chính sách cố định và cache skeleton ấm dần trong mỗi tiến trình, vì vậy không dùng các số thời gian này để tuyên bố một thuật toán nhanh hơn một cách tổng quát. Không có quá trình ngẫu nhiên hoặc huấn luyện trong bước 09, nên seed được ghi là không áp dụng.

## Đánh giá tham chiếu và phân tích lỗi

Chạy toàn bộ phần phân tích trên các snapshot đang có bằng một lệnh:

```powershell
.\run-analysis.cmd
```

Lệnh này chạy bước 09–12 và lưu mỗi phiên riêng. Không chạy lại các bước thu dữ liệu 01/02/06. Nếu chỉ muốn đọc kết quả đã có, không cần chạy lại: các tệp `latest.json` trỏ tới phiên gần nhất.

Để chạy từng phần:

```powershell
.\.venv\Scripts\python.exe -X utf8 .\10_evaluate_references.py
.\.venv\Scripts\python.exe -X utf8 .\11_analyze_reference_errors.py
.\.venv\Scripts\python.exe -X utf8 .\12_export_presentation_assets.py
```

`configs/reference_brand_aliases.csv` chỉ đối chiếu chính xác thương hiệu được nguồn ghi nhận với danh mục. `Other` và thương hiệu ngoài danh mục không trở thành nhãn âm. Trong snapshot có 760 URL phù hợp ở dữ liệu gốc, 757 qua chuẩn hóa, 544 cặp hostname–thương hiệu nguồn, 521 hostname. Ba hồ sơ bị loại trước khi chấm điểm vẫn được giữ trong mẫu số của phân tích URL đầu-cuối.

Kết quả trên 544 cặp tham chiếu:

| Chính sách | Khớp thương hiệu nguồn | Khớp và vào hàng đợi ở ngưỡng 0,8 |
|---|---:|---:|
| B0 |83/544|2/544|
| B1 |82/544|17/544|
| B1_U |104/544|20/544|
| B1_S |85/544|20/544|
| B2 |107/544|23/544|

Đây không phải Accuracy/Recall phishing. Các cặp có nhiều thương hiệu trên cùng hostname và những cặp bị lọc bởi danh mục vẫn nằm trong mẫu số. CI 95% được bootstrap 1.000 lần theo 470 nhóm tên miền, seed 20261210. `paired_policy_differences.csv` ghi chênh lệch ghép cặp, giới hạn trong tập tham chiếu phát triển này.

P@k và nDCG trong `target_retrieval_metrics.csv` là truy hồi thương hiệu trên 466 hostname có thương hiệu nguồn nhất quán trong snapshot. Có 8 truy vấn thương hiệu được nguồn hỗ trợ; GitHub và Spotify chưa có tham chiếu nên là NA, không tự điền 0. Các số này không thay precision@k của cảnh báo CT. Số mẫu dương, mức phổ biến, trần P@k và độ nhạy với các điểm bằng nhau được ghi cho từng truy vấn.

Phân tích bước 11 giữ cả hai chiều thay đổi: B1→B2 có 40 cặp mới khớp thương hiệu nguồn và 15 cặp mất khớp, tăng ròng 25. Các vị trí token chỉ là chẩn đoán sau thực nghiệm, không tạo nhãn look-alike hoặc nhãn an toàn. Không có URL ứng viên nào được truy cập trong các bước này. Trong 544 cặp có thương hiệu nguồn phù hợp không có hostname IDN; hiệu ứng của phương án U trên tập tham chiếu này đến từ ánh xạ chuỗi ASCII, chưa xác minh hiệu quả phát hiện IDN đồng hình.

Gói `outputs/for_presentation/<phiên>/` có 8 hình phân tích và thêm 2 sơ đồ luồng khi các gói bằng chứng đã được tạo. Có bảng nguồn, `NGUON_HINH.csv` và ZIP cùng checksum. Đọc `DOC_TRUOC_KHI_TRINH_BAY.txt` trước khi đưa số liệu vào slide. Đây là gói tài nguyên, chưa phải file PowerPoint hoàn chỉnh.

Phiếu duyệt CT ở `reference_evaluation/<phiên>/review_packet/`. Có 94 hồ sơ (hợp top 50 nhóm của mỗi chính sách), roster đầy đủ và truy vết nguồn. Hai phiếu A/B còn trống; cần hai người thật nếu muốn đánh giá độc lập theo hướng dẫn. Sao chép phiếu để điền, giữ nguyên các tệp nguồn đã đóng băng. Nhãn chưa có, bất đồng hoặc `uncertain` phải giữ là thiếu nhãn.

Các fixture trong kiểm thử không được thêm vào dữ liệu thực nghiệm. Các snapshot nguồn vẫn được giữ nguyên; phần phân tích chỉ xuất thư mục kết quả mới. Sau phần kiểm chứng CT có 74 kiểm thử; kết quả thực thi được lưu trong log kiểm tra hiện hành, không sửa lại log của các phiên cũ.

## Bằng chứng nguồn và luồng dữ liệu

Tạo một phiên polling ngắn từ API CT công khai, lưu riêng với thí nghiệm:

```powershell
.\.venv\Scripts\python.exe -X utf8 .\13_capture_data_flow.py --cycles 3 --budget 8 --interval 2
```

Phiên đầu ngày 11/12/2026 có 40 mục CT, 188 lượt tên DNS, 940 quyết định của năm chính sách; kiểm được 9 chữ ký STH và 5 inclusion proof cho các leaf đại diện. Không có host B2 nào đạt ngưỡng trong phiên nhỏ đó. Google là nguồn chỉ đọc lịch sử; Cloudflare được liệt kê usable nhưng không có mục mới giữa các chu kỳ quan sát; DigiCert có mục mới và backlog. Không tuyên bố bắt được phishing, realtime hoặc theo kịp tốc độ log.

Kiểm chứng chính snapshot đã dùng cho bảng thực nghiệm:

```powershell
.\.venv\Scripts\python.exe -X utf8 .\14_build_dataflow_evidence.py
```

Bước 14 đọc lại toàn bộ raw CT, kiểm 140 tệp nguồn/metadata, giải mã khớp 3.072 mục và 5.241 lượt tên với bảng bước 03. Với mỗi operator, chọn một leaf có DNS theo thứ tự chỉ số, không theo điểm. Proof tải bổ sung phải khớp leaf gốc và xác minh được với `tree_size`/root đã ký của snapshot cũ. Điểm của các ví dụ phải tái tạo đúng bảng điểm đã lưu.

Hai gói nằm riêng trong `outputs/evidence/dataflow` và `outputs/evidence/experiment_flow`, có `latest.json`, sơ đồ PNG/SVG, raw API, URL, thời điểm, checksum và hướng dẫn truy vết. Có thể kiểm lại bằng `--verify <thư mục phiên>` của script tương ứng; chế độ này không gọi mạng và không tải bù bảng Unicode nếu thiếu. Cần cùng phiên bản dữ liệu, mã và môi trường đã ghi để tái tạo điểm.

Chỉ leaf đại diện của mỗi lô/nhà vận hành có inclusion proof riêng. Không xác minh toàn bộ log, chữ ký danh mục log độc lập, consistency/gossip, chuỗi tin cậy TLS hoặc nội dung website. Tên được đọc từ certificate/TBSCertificate trong `leaf_input`, không tin `extra_data` làm danh tính. Chữ ký STH kiểm với khóa lấy từ danh mục log qua HTTPS; điều này không tạo nhãn giả mạo.

Chạy lại bước 12 để đưa sơ đồ và toàn bộ bằng chứng vào gói trình bày. `run-analysis.cmd` không tự thu thêm mạng; các bước 13/14 là thao tác nguồn riêng có chủ đích. Số đếm của phiên thu mới không được thay thế số liệu snapshot cũ.

## Việc còn lại cho cuối kỳ

1. Hoàn thành người duyệt thật theo định nghĩa look-alike và phạm vi đã chuẩn bị; không đoán nhãn từ điểm của chính thuật toán.
2. Chốt quy tắc trên dữ liệu phát triển; chuẩn bị tập giữ lại theo thời gian hoặc nhóm phù hợp cho đánh giá cuối.
3. Có nhãn duyệt độc lập cho precision@k và phân loại cảnh báo nhầm. Không dùng những tên chưa biết làm mẫu âm.
4. Đo time-to-alert với định nghĩa và mốc thu thực tế; chưa có số đo đó từ bước 09.
5. Giao diện local, phần tái hiện Table 2 (bước 15–17), dịch vụ giám sát CT (bước 21), slide thuyết trình và báo cáo cuối kỳ đã được hoàn thiện đồng bộ với số liệu đã khóa checksum của bộ code này.

`requirements-lock.txt` ghi đúng các phiên bản hiện cài trong môi trường Python 3.14. Trên môi trường mới, cài bằng `python -m pip install -r requirements-lock.txt`; cần có các snapshot đóng băng tương ứng trước khi chạy bước 09.
