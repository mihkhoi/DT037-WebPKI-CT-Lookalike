# Tự chạy và hiểu demo DT037

Tài liệu hướng dẫn cho Đinh Ngọc Minh Khôi, lớp 11_CNPM2. Đối chiếu với code và kết quả đang lưu ngày 11/12/2026. Tài liệu này không thay đổi phương pháp, dữ liệu, ngưỡng hay nhãn của nghiên cứu.

## 1. Hiểu bài trong một phút

Đồ án đọc bản ghi chứng thư và tiền chứng thư trong Certificate Transparency (CT) công khai, lấy tên DNS trong trường SAN, chuẩn hóa tên, rồi so với danh mục 10 thương hiệu. Kết quả là danh sách tên cần ưu tiên xem xét. Công cụ không truy cập website của các tên đó và chưa xác nhận ý định giả mạo.

Luồng chính:

```text
Danh mục Google → chọn CT log → CT API hoặc phản hồi thật đã lưu
→ đọc SAN DNS → chuẩn hóa IDNA và tách theo PSL
→ tính năm phương án B0–B2 → xét ngưỡng và danh mục
→ lưu bản ghi, cảnh báo, vị trí đọc → hiển thị hồ sơ có nguồn
```

Bài báo nền nghiên cứu quản trị WebPKI, không cung cấp một mô hình học sâu phát hiện look-alike. Đồ án tái hiện có chọn lọc quy tắc biểu quyết của bài báo và xây phần kỹ thuật CT theo đề môn học. Xem thêm `PAPER_REPRODUCTION.md`.

| Thuật ngữ | Nghĩa trong demo |
|---|---|
| CT log | Sổ ghi công khai cho chứng thư/tiền chứng thư; có thể kiểm chứng bằng cấu trúc cây Merkle. |
| SAN DNS | Các tên DNS ghi trong chứng thư. Một mục có thể có nhiều tên. |
| Hostname | Một tên đầy đủ, ví dụ `mail.example.com`. |
| Tên đăng ký theo PSL | Ví dụ `example.com`; với `mail.example.co.uk` là `example.co.uk`. Dự án bật cả phần PRIVATE của PSL để xác định ranh giới nhóm khi xử lý. |
| Nhãn đăng ký | Phần `example` trong hai ví dụ trên; B0 so sánh phần này với nhãn thương hiệu. |
| Nhãn phụ | Ví dụ `mail`; `google.account.example.com` có hai nhãn phụ `google`, `account`. |
| Cursor | Chỉ số mục tiếp theo cần đọc của từng log. |
| Snapshot / replay | Snapshot là phản hồi công khai đã lưu tại một thời điểm; replay là xử lý lại các phản hồi ấy. Dữ liệu thật vẫn giữ ngày tải gốc. |

Danh mục log Google là danh sách nơi đọc dữ liệu, không phải sẵn một bộ tên miền phishing. Có chứng thư hoặc có mặt trong CT chưa chứng minh tên thuộc thương hiệu đang bị so sánh.

## 2. Mở chương trình

Chạy trong PowerShell:

```powershell
cd <thu-muc-du-an>
.\run-demo.cmd
```

Giữ PowerShell mở, vào **http://127.0.0.1:8037**. Dùng Ctrl+C trong PowerShell để dừng. Không phải chạy lại 01/02/06 hay thu dữ liệu mới trước mỗi lần demo.

Nếu muốn buổi tập có hàng đợi trống riêng mà giữ lịch sử cũ, dừng server rồi dùng:

```powershell
.\.venv\Scripts\python.exe -X utf8 .\15_review_ui.py --monitor-root outputs/ct_monitor/buoi-tap-01
```

Khi kiểm tra tắt/mở lại, phải dùng **đúng lệnh và đúng thư mục monitor-root đã chọn**. Chạy `run-demo.cmd` dùng thư mục mặc định khác với `buoi-tap-01`. Lần tập tiếp theo từ đầu có thể đặt `buoi-tap-02`; không cần xóa database.

## 3. Trình bày theo bốn tab, khoảng 10–12 phút

### Tab 01 · Nguồn dữ liệu — khoảng 1 phút

1. Chỉ vào các ô số liệu: 3.072 mục CT thí nghiệm, 4.205 hostname CT ứng viên, 42.164 hồ sơ URL PhishTank và phiên thu mới.
2. Chọn một hồ sơ nguồn. Chỉ ra `original_api_url`, `leaf_index`, `raw_dns_name`, `ct_timestamp_utc`, `original_download_at_utc`, `normalized`, `scores`.
3. Giải thích ngày CT, ngày tải và ngày phát lại là ba mốc khác nhau. Đặc biệt mẫu Google có leaf lịch sử trong log readonly.

Cách nói: “Em lưu phản hồi gốc, URL API, thời điểm và checksum để lần từ kết quả về dữ liệu nguồn. Một chứng thư có thể chứa nhiều tên DNS, nên số mục CT và số hostname khác nhau.”

### Tab 02 · Giải thích điểm — khoảng 3 phút

Ba nút mẫu chỉ phục vụ minh họa, không đưa chuỗi nhập tay vào bộ dữ liệu nghiên cứu. Không thêm `https://` hoặc đường dẫn URL vào ô tên miền.

**Ví dụ A: `mail.google.com`**

- Bấm “Miền phụ chính thức” hoặc nhập tên rồi bấm “Phân tích”.
- Kết quả tách: tên đăng ký `google.com`, nhãn đăng ký `google`, tên phụ `mail`.
- Năm phương án có thể khớp Google ở điểm 1. Cờ khớp danh mục bật nên không đưa vào hàng đợi.
- Danh mục là quy tắc lọc của nguyên mẫu, chưa xác nhận toàn bộ quyền sở hữu hoặc nội dung website.

**Ví dụ B: `goog1e.com`**

- Bấm “Ví dụ chữ giống nhau”. Chuỗi có số `1` thay cho chữ `l`.
- B0 = 0,8333; B1 = 0,9333; B1_U = 1; B1_S = 0,9333; B2 = 1.
- B0 cần một phép thay trong chuỗi dài 6: `1 - 1/6 = 0,8333`.
- Skeleton ánh xạ `1` về `l` trong biểu diễn so sánh, nên nhánh U khớp chuỗi `google`.
- Đây là chuỗi minh họa, không phải bằng chứng tên này đang phục vụ tấn công.

**Ví dụ C: `google.login-check.com`**

- Bấm “Ví dụ thương hiệu trong miền phụ”.
- Tên đăng ký là `login-check.com`; nhãn đăng ký là `login-check`; `google` là nhãn phụ.
- B0/B1 chỉ so nhãn đăng ký. B1_S/B2 thấy nguyên nhãn phụ `google`, chọn Google với điểm 1.
- Đọc thương hiệu trong từng dòng: các phương án có thể chọn thương hiệu khác nhau.
- Nhánh S khớp nguyên nhãn phụ; không phải tìm chuỗi `google` ở mọi vị trí tùy ý.

Cách nói: “Em giữ tên DNS gốc và chỉ tạo thêm biểu diễn để so sánh. Điểm cao thể hiện mức ưu tiên kiểm tra. Điểm 1 không phải xác suất giả mạo 100%.”

### Tab 03 · Người phân tích duyệt — khoảng 1 phút

Mở một hồ sơ, xem tên đăng ký, các hostname và nguồn CT. Giới thiệu nhãn, lý do, bằng chứng và lựa chọn chưa đủ căn cứ. Chỉ giới thiệu giao diện khi tập demo; không điền phiếu nghiên cứu giả.

Hai phiếu A/B dành cho hai người thật đánh giá độc lập. Chưa có người thứ hai thì để B trống. Trạng thái công việc trong tab 04 không điền các phiếu này.

Hiện tập development có 94 hồ sơ, tập thu sau khóa phương pháp có 111 hồ sơ; cả hai còn thiếu nhãn người. Không đổi nhãn thiếu thành “không phishing”.

### Tab 04 · Cảnh báo CT — khoảng 4 phút

Chọn nguồn **Phát lại CT đã lưu** để tập phần chính không cần mạng.

| Thao tác | Kết quả cần quan sát | Điều chứng minh |
|---|---|---|
| Bấm “Đọc tiếp 1 lượt” trên kho trạng thái mới | 27 mục CT, 4 cảnh báo cần xem xét | Chương trình thực sự đọc một lô rồi lưu kết quả. |
| Xem bảng cursor Google | Bắt đầu 3501950693, đọc tiếp tại 3501950720 | API trả 27 mục nên cursor tăng 27, dù ngân sách yêu cầu là 64. |
| Bấm “Xem hồ sơ” ở một cảnh báo | Điểm đủ năm phương án, lý do, nguồn và các mốc thời gian | Kết quả có giải thích và truy vết. |
| Chọn “Chưa đủ căn cứ”, ghi “Tập thao tác giao diện, chưa kết luận giả mạo”, bấm “Lưu trạng thái theo dõi” | Trạng thái và ghi chú được lưu | Theo dõi công việc; không tạo nhãn nghiên cứu. |
| Chờ lượt đọc dừng; Ctrl+C; mở lại bằng đúng lệnh cũ; quay lại tab 04 | Số đếm, cursor, trạng thái, ghi chú vẫn còn | Trạng thái được lưu trên đĩa, không chỉ trong bộ nhớ. |
| Bấm “Chạy”, chờ “Đã phát lại hết bản lưu” | Tổng 320 mục, 990 hostname riêng, 6 cảnh báo riêng biệt | Tiếp tục phần còn lại của bản lưu. |
| Bấm “Chạy” thêm lần nữa | 0 mục mới, 0 cảnh báo mới; tổng vẫn 320/6 | Chống trùng khi đọc lại. |
| Bấm “Xuất chứng cứ JSON” | Tải dữ liệu nguồn, cursor, quyết định; không có ghi chú riêng | Có tệp chứng cứ để lưu cùng bài trình bày. |

Nếu đã có 320/6 ngay khi mở thì kho này từng đọc hết. Tạo một thư mục buổi tập mới theo mục 2 để xem lại từ đầu. Đổi trạng thái từ “Mới” sang “Đã xem” chỉ giảm số cảnh báo mới chưa xem; tổng số cảnh báo vẫn giữ nguyên. Kiểm tra bộ lọc khi tưởng cảnh báo biến mất.

Ví dụ thật trong bản replay: một hostname dưới `microsoft-int.com` được chọn gần Microsoft với B2 khoảng 0,9429. Danh mục nhỏ có `microsoft.com` chưa bao quát mọi miền của tổ chức; tên giống thương hiệu có thể thuộc nhiều tình huống. Không được kết luận chủ sở hữu hay hành vi tấn công chỉ bằng điểm này. Hai hostname `goodbean.co` và `www.goodbean.co` có điểm gần Google khoảng 0,8056, cho thấy phép đo tương đồng có thể chọn cả chuỗi chỉ tình cờ giống. Các hồ sơ này vẫn cần đánh giá có căn cứ.

Cách nói: “Cursor và dữ liệu được ghi cùng giao dịch. Chỉ khi lưu thành công chương trình mới xác nhận đã đọc qua lô. Khóa bản ghi ngăn đọc trùng; khóa cảnh báo gom cùng hostname và thương hiệu. Em kiểm tra bằng cách tắt/mở lại rồi chạy lại cùng bản lưu.”

## 4. Năm thuật toán thực sự làm gì?

Đây là năm **phương án xếp hạng bằng quy tắc**, không có bước huấn luyện mạng nơ-ron. Mỗi hostname được so với 10 thương hiệu; mỗi phương án chọn thương hiệu có điểm cao nhất. Hòa điểm được xử lý theo thứ tự cố định để chạy lại được.

Gọi `L` là độ giống Levenshtein chuẩn hóa, `J` là Jaro–Winkler; hai chuỗi so sánh là nhãn đăng ký và nhãn thương hiệu:

```text
L(x,b) = 1 - khoảng_cách_sửa(x,b) / max(độ_dài(x), độ_dài(b))
B0     = L trên ASCII
B1     = max(L, J) trên ASCII; Jaro–Winkler dùng prefix_weight = 0,1
B1_U   = max(L, J) trên skeleton
B1_S   = max(B1, tín_hiệu_nhãn_phụ_ASCII)
B2     = max(B1_U, tín_hiệu_nhãn_phụ_skeleton)
```

- Levenshtein đếm phép thêm, xóa, thay ký tự; sửa càng ít thì điểm càng cao.
- Jaro–Winkler thêm cách so vị trí/thứ tự ký tự và ưu tiên phần đầu giống nhau.
- U dùng biểu diễn ký tự dễ nhầm từ bảng Unicode đã đóng băng. Code dùng `NFD(casefold) → ánh xạ một lượt → NFD`, chưa tuyên bố triển khai đầy đủ UTS #39. Skeleton còn có thể ánh xạ ASCII, không chỉ ký tự quốc tế.
- S nhận 1 khi một nhãn phụ đầy đủ khớp nhãn thương hiệu, ngược lại là 0.
- Các nhánh lấy **max**, không cộng trọng số. Skeleton có thể đổi chuỗi theo cả hai hướng, nên không khẳng định B2 luôn cao hơn B1.

Quy tắc hàng đợi hiện tại: **B2 ≥ 0,8 và không khớp danh mục miền tham chiếu**. Ngưỡng 0,8 là mốc minh họa cố định, chưa tối ưu trên validation. Điểm không được hiệu chuẩn thành xác suất độc hại.

B1 so B0 cho thấy ảnh hưởng của phép đo thứ hai; B1_U so B1 cho thấy ảnh hưởng của biểu diễn; B1_S so B1 cho thấy nhánh phụ; B2 kết hợp hai nhánh. Đó là cách phân tích đóng góp từng thành phần (ablation).

## 5. Giải thích đúng các số liệu

### Các tập dữ liệu có đơn vị và mục đích riêng

| Phạm vi | Số liệu đã lưu | Ý nghĩa |
|---|---|---|
| CT thực nghiệm gốc | 3.072 mục → 5.241 lượt DNS → 4.205 hostname ứng viên; 352 nhóm PSL | Dùng so sánh năm phương án. Số mục, số lượt DNS, hostname, nhóm miền là các đơn vị khác nhau. |
| PhishTank 10/12/2026 | 42.164 hồ sơ URL → 42.081 qua chuẩn hóa → 15.668 hostname | 83 hồ sơ bị loại có lý do; nguồn gán nhãn ở mức URL. |
| Đối chiếu thương hiệu nguồn | 544 cặp hostname–thương hiệu, từ 521 hostname | Dùng xem thương hiệu thuật toán chọn có khớp thương hiệu nguồn ghi không. |
| Truy hồi thương hiệu | 466 hostname có thương hiệu nguồn nhất quán; 8 truy vấn có tham chiếu | Dùng P@k và nDCG của truy hồi thương hiệu. GitHub/Spotify chưa có tham chiếu nên là NA. |
| CT mới dùng replay monitor | 320 mục → 1.020 lượt DNS → 990 hostname → 6 cảnh báo | Minh họa luồng giám sát và lưu vị trí. Không trộn với 3.072 mục gốc. |
| CT mới sau lọc nghiên cứu | 399 hostname, 118 nhóm; 111 hồ sơ hợp top-50 | Đã lọc thời gian, trạng thái log và nhóm đã thấy; vẫn chờ nhãn người. |

### Khối lượng phải duyệt ở ngưỡng 0,8

Nguồn: `BANG_01_WORKLOAD.csv` trong gói hình mới nhất.

| Tập | B0 | B1 | B1_U | B1_S | B2 |
|---|---:|---:|---:|---:|---:|
| CT gốc | 0 | 28 | 28 | 28 | 28 |
| PhishTank | 20 | 113 | 129 | 119 | 135 |

Đây là số hostname được chọn để duyệt. Nhiều hơn có thể tăng cơ hội tìm thấy trường hợp cần quan tâm, đồng thời tăng việc phải duyệt. Chưa có nhãn thì chưa biết phần tăng là đúng hay sai. 28 hostname CT được gộp thành một nhóm thương hiệu–miền đăng ký, không phải 28 vụ tấn công độc lập. Số 28 thuộc snapshot gốc, số 6 thuộc bản CT khác dùng demo monitor.

### Chất lượng truy hồi thương hiệu trong tập tham chiếu

Nguồn: `BANG_04_TRUY_HOI_MACRO.csv`, các hàng `k=10`.

| Phương án | Macro P@10 | Macro nDCG@10 |
|---|---:|---:|
| B0 | 0,3500 | 0,4235 |
| B1 | 0,3625 | 0,4428 |
| B1_U | 0,3625 | 0,4539 |
| B1_S | 0,3875 | 0,4861 |
| B2 | 0,4000 | 0,5022 |

Với từng thương hiệu, P@10 đếm số hostname khớp thương hiệu nguồn trong 10 tên đầu, chia 10. Macro là trung bình trên 8 thương hiệu có tham chiếu. B2 = 0,4 nghĩa là trung bình 4 trong 10 tên đầu khớp thương hiệu nguồn trong tập này. Đây chưa phải precision của hàng đợi cảnh báo CT.

nDCG xét cả vị trí: tên đúng càng gần đầu được thưởng nhiều hơn. Với nhãn nhị phân, DCG@k là tổng `relevance_i / log2(i+1)` từ vị trí 1 đến k; nDCG chia DCG cho DCG của thứ tự lý tưởng. 0,5022 không có nghĩa chính xác 50,22%.

Đối chiếu trên 544 cặp: B0/B1/B1_U/B1_S/B2 khớp thương hiệu nguồn lần lượt 83/82/104/85/107 cặp. B1→B2 có 40 cặp mới khớp và 15 cặp mất khớp, tăng ròng 25. Đây là phân tích cả mặt được và mất; không gọi 40 cặp là 40 vụ phishing xác minh.

Chênh lệch đối chiếu B1→B2 là 4,60 điểm phần trăm; CI bootstrap theo nhóm 95% [1,25; 8,59] điểm phần trăm, trên chính tập development này. Dùng 1.000 lượt, 470 cụm PSL, seed 20261210. Đây chưa phải kết quả test độc lập. Trong 544 cặp không có hostname IDN, nên chưa dùng bảng này kết luận bắt IDN đồng hình tốt hơn.

### Tính ổn định và chi phí

Ba tiến trình chấm cùng snapshot cho tệp điểm có checksum giống nhau: xác nhận tính xác định. Chúng không phải ba fold độc lập và không có huấn luyện ngẫu nhiên trong bước này.

Một phép đo replay riêng trên 5.241 lượt DNS cho B0 khoảng 0,490–0,507 giây, B2 khoảng 0,671–0,699 giây qua ba lượt. Đây là số trên máy và điều kiện đo đã ghi; cache, thứ tự và phạm vi tiến trình ảnh hưởng kết quả. Không dùng làm tốc độ toàn hệ thống CT.

Các số receive→decision trong bước 18 đo từ lúc nhận lô tới quyết định của chương trình capture, chưa gồm trọn polling, kiểm proof, cập nhật UI hay gửi thông báo. Chúng không phải thời gian từ khi tấn công bắt đầu đến lúc phát hiện, cũng không phải latency đã đo của monitor mới.

126 kiểm thử đạt là kết quả kiểm tra phần mềm, không phải 126 tên phishing phát hiện đúng hay accuracy của detector.

## 6. API trực tiếp — làm sau khi thành thạo replay

1. Trong tab 04, dừng worker trước khi đổi nguồn sang **Thu CT từ API công khai**.
2. Bấm **Đọc tiếp 1 lượt** để đọc một chu kỳ có giới hạn.
3. Quan sát số mục tăng, cursor, tree size và backlog. Nếu nguồn lỗi, đọc lỗi trên màn hình; không ghi thành thu thành công.
4. Lần đầu bắt đầu từ tối đa 64 mục cuối mỗi log usable trong cấu hình. Các lần sau tiếp tục từ vị trí đã lưu, kể cả sau khi mở lại.
5. Nếu 0 cảnh báo, giải thích rằng các tên đọc được trong lượt này không đạt quy tắc hàng đợi. Không hạ ngưỡng để cố tạo kết quả đẹp.
6. Bấm **Dừng** trước khi kết thúc. Replay và live có kho trạng thái riêng.

Phiên kiểm chứng đã lưu ngày 11/12 có tổng 192 mục qua hai tiến trình và 0 cảnh báo. Con số API ở buổi demo mới có thể khác do log tăng, trạng thái nguồn thay đổi hoặc mạng lỗi; không hứa lặp lại đúng 192.

Checksum hỗ trợ phát hiện tệp thay đổi; chữ ký STH kiểm đầu cây theo khóa log; inclusion proof kiểm một leaf có trong cây; consistency proof kiểm quan hệ thêm tiếp giữa hai đầu cây. Những điều đó không xác nhận website an toàn hay chủ ý giả mạo. Replay chỉ có proof cho các leaf đại diện đã ghi, không phải mọi leaf; UI ghi rõ hồ sơ nào chưa có proof riêng.

## 7. Tái hiện phần bài báo và mở hình số liệu

Nếu cần chạy phần bài báo, dùng PowerShell thứ hai hoặc dừng server trước:

```powershell
.\.venv\Scripts\python.exe -X utf8 .\17_reproduce_paper.py
```

Đồ án kiểm nguồn và tái tính 10 thông báo biểu quyết CA/Browser Forum thật, có 9 đủ quorum, ma trận 7/1/1/0. Đây là tập con, không thay toàn bộ 209 ballot/186 đủ quorum trong bài báo. Cần xem nhãn hàng/cột của bảng khi giải thích từng ô. Code CT+Unicode là phần kỹ thuật phát triển theo đề môn học, không phải detector của tác giả.

Mở gói hình hiện hành:

```powershell
$assetIndex = Get-Content .\outputs\for_presentation\latest.json -Raw | ConvertFrom-Json
Invoke-Item $assetIndex.output
```

Hình 00: luồng dữ liệu gốc; 01: số tên cần duyệt; 02: số nhóm cần duyệt; 03–05: đối chiếu thương hiệu; 06: truy hồi P@k/nDCG; 07: cả ca tăng và giảm; 08: chẩn đoán vị trí token; 09: phiên CT mới; 10: phần tái hiện bài báo; 11: chi phí và độ trễ theo phạm vi đã ghi. Các bảng CSV và `NGUON_HINH.csv` nằm cùng thư mục, có đường dẫn nguồn/checksum.

Không cần chạy `run-analysis.cmd` để đọc các hình đã có. Lệnh đó tạo một phiên phân tích mới nếu cần tính lại.

## 8. Câu hỏi dễ gặp khi bảo vệ

**Vì sao dùng CT?** Vì đây là nguồn quan sát chứng thư công khai có thể truy vết. Công cụ có thể xem tên từ SAN mà không quét website. Mẫu theo ngân sách hiện tại chưa bao phủ toàn bộ Internet và chưa chứng minh phát hiện trước tấn công.

**Vì sao không chỉ kiểm chứng thư có hợp lệ không?** Trọng tâm là tên DNS có giống thương hiệu khác không. Tên miền gây nhầm lẫn vẫn có thể có chứng thư cho chính tên đó. Chương trình hiện không xác minh toàn bộ chuỗi TLS hay ý định chủ website.

**Có AI hoặc học máy không?** Bộ phát hiện hiện là các quy tắc xếp hạng xác định. Có baseline, biến thể và ablation; không có mô hình học sâu được huấn luyện.

**Điểm mới so baseline là gì?** Bổ sung cách đo chuỗi, biểu diễn ký tự dễ nhầm, nhánh thương hiệu trong nhãn phụ; kèm hệ thống có nguồn, trạng thái bền vững và giải thích quyết định. So với bài báo nền phải nói rõ đây là phần phát triển kỹ thuật riêng, không tuyên bố vượt kết quả paper.

**B2 tốt hơn chưa?** Trên tập tham chiếu development, B2 có số truy hồi thương hiệu cao hơn B0; có cả ca được và ca mất. Chưa có nhãn CT độc lập nên chưa kết luận B2 tốt hơn trong phát hiện phishing thực tế.

**Còn thiếu gì?** Nhãn CT của người thật, phân loại false positive có căn cứ, đánh giá tập mới, và số đo độ trễ đầu cuối phù hợp nếu cần kết luận về vận hành thực tế. Báo cáo/slide phải giữ các giới hạn này.

## 9. Khi gặp vấn đề lúc tập

- Trang không mở: giữ PowerShell đang chạy, kiểm URL/cổng. Nếu cổng 8037 đã dùng, dừng bản demo cũ của mình hoặc chạy `15_review_ui.py --port 8038` rồi mở đúng cổng 8038. Giữ cùng `--monitor-root` nếu đang kiểm tiếp tục trạng thái.
- `python.exe` không tìm thấy: kiểm đúng thư mục và `.venv`; xem `INSTALL.md`, không thay bằng một Python khác tùy ý.
- Tên miền bị từ chối: nhập hostname thuần, không URL; kiểm ký tự và hậu tố. Chương trình áp dụng PSL đóng băng của thí nghiệm; tên bị loại không có nghĩa là phishing hoặc chắc chắn không tồn tại.
- Cảnh báo không xuất hiện: kiểm nguồn, bộ lọc, trạng thái lượt đọc và kho đã đọc hết chưa. Live không có cảnh báo là tình huống hợp lệ.
- Không muốn ảnh hưởng dữ liệu cũ: dùng thư mục buổi tập mới; không sửa CSV gốc, ngưỡng nghiên cứu hay tự tạo nhãn để có số đẹp.

## Nguồn để đọc thêm

- [Certificate Transparency: How CT works](https://certificate.transparency.dev/howctworks/).
- [Public Suffix List: Learn more](https://publicsuffix.org/learn/).
- [Bài báo nền, DOI 10.1093/cybsec/tyaf018](https://doi.org/10.1093/cybsec/tyaf018).
- `CT_MONITOR_DEMO.md`: chi tiết cursor, giao dịch, phạm vi proof và các lệnh CLI.
- `CODE_GUIDE.md`: tệp nào xử lý việc gì.
- `outputs/for_presentation/latest.json`: trỏ đến bảng và hình mới nhất.
