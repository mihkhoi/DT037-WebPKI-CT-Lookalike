"""Gom hình và bảng thật; giữ đường dẫn nguồn, checksum và phạm vi metric."""

import csv
import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BASE = ROOT / "outputs/results/20261209T162133_721002Z"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def latest(kind):
    path = ROOT / json.loads((BASE / kind / "latest.json").read_bytes())["output"]
    manifest = json.loads((path / "artifact_manifest.json").read_bytes())
    for name, digest in manifest.items():
        if sha(path / name) != digest:
            raise ValueError(f"Artifact thay doi: {path / name}")
    return path


def latest_extra(kind):
    pointer = ROOT / "outputs" / kind / "latest.json"
    if not pointer.is_file():
        return None
    folder = ROOT / json.loads(pointer.read_bytes())["output"]
    for name, digest in json.loads((folder / "artifact_manifest.json").read_bytes()).items():
        if sha(folder / name) != digest:
            raise ValueError(f"Artifact thay doi: {folder / name}")
    return folder


def main():
    scoring = latest("policy_comparison_unicode")
    evaluation = latest("reference_evaluation")
    diagnostics = latest("reference_error_analysis")
    evaluation_config = json.loads((evaluation / "experiment_config.json").read_bytes())
    diagnostic_config = json.loads((diagnostics / "analysis_config.json").read_bytes())
    if ROOT / evaluation_config["input_score_session"] != scoring:
        raise ValueError("Phien 10 chua danh gia phien 09 gan nhat.")
    if ROOT / diagnostic_config["source_evaluation"] != evaluation:
        raise ValueError("Phien 11 chua phan tich phien 10 gan nhat.")
    session = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    container = ROOT / "outputs/for_presentation"
    output = container / session
    output.mkdir(parents=True, exist_ok=False)
    figures = [
        (
            scoring,
            "policy_comparison_unicode.png",
            "01_so_ten_duoc_chon.png",
            "policy_summary.csv",
            "Review workload at illustrative threshold; not detection accuracy",
        ),
        (
            scoring,
            "grouped_review_workload.png",
            "02_khoi_luong_theo_nhom.png",
            "policy_summary.csv",
            "Groups defined by predicted brand and PSL boundary",
        ),
        (
            evaluation,
            "reference_agreement_and_coverage.png",
            "03_doi_chieu_thuong_hieu_va_CI.png",
            "reference_policy_metrics.csv",
            "544 observed host-source-brand pairs; exploratory cluster bootstrap",
        ),
        (
            evaluation,
            "routing_error_categories.png",
            "04_nhom_ket_qua_dinh_tuyen.png",
            "routing_error_categories.csv",
            "Source-target routing outcomes; not phishing false-positive classes",
        ),
        (
            evaluation,
            "B2_source_target_confusion.png",
            "05_ma_tran_thuong_hieu_B2.png",
            "source_target_confusion.csv",
            "Source vs predicted brand; not binary maliciousness confusion matrix",
        ),
        (
            evaluation,
            "target_retrieval_metrics.png",
            "06_truy_hoi_thuong_hieu_Pk_nDCG.png",
            "target_retrieval_macro.csv",
            "466 snapshot-unambiguous hosts, 8 reference-bearing brand queries; not CT field precision",
        ),
        (
            diagnostics,
            "agreement_gains_and_losses.png",
            "07_ca_tang_va_giam.png",
            "policy_transition_counts.csv",
            "Source-target agreement gains and losses on identical reference pairs",
        ),
        (
            diagnostics,
            "target_token_locations.png",
            "08_vi_tri_token_thuong_hieu.png",
            "signal_counts.csv",
            "Post-hoc token diagnostic; token absence is not a negative look-alike label",
        ),
    ]
    paper = latest_extra("paper_reproduction")
    operations = latest_extra("operational_evaluation")
    ct_reviews = latest_extra("ct_review_evaluation")
    prospective = latest_extra("prospective_evaluation")
    if paper:
        figures.append(
            (
                paper,
                "paper_table2_selective_reproduction.png",
                "10_tai_hien_bang2_bai_bao.png",
                "table2_comparison.csv",
                "Published aggregate vs verified convenience subset; different periods and sizes, not detector accuracy",
            )
        )
    if operations:
        figures.append(
            (
                operations,
                "latency_and_replay_cost.png",
                "11_do_tre_va_chi_phi.png",
                "summary.json",
                "Observed receive-to-decision and separate offline replay; not issuance-to-alert or attack lead time",
            )
        )
    evidence = {}
    live_proofs = None
    for kind, name, picture, source_name, scope in (
        (
            "experiment_flow",
            "CHUNG_CU_SNAPSHOT",
            "00_luong_du_lieu_thuc_nghiem.png",
            "experiment_flow_counts.json",
            "Frozen experiment snapshots; three representative historical-root leaf proofs, not proof for every leaf",
        ),
        (
            "dataflow",
            "CHUNG_CU_PHIEN_THU",
            "09_luong_du_lieu_phien_thu_moi.png",
            "summary.json",
            "Separate bounded polling session; never merge these counts into the frozen benchmark",
        ),
    ):
        pointer = ROOT / "outputs/evidence" / kind / "latest.json"
        if not pointer.is_file():
            continue
        folder = ROOT / json.loads(pointer.read_bytes())["output"]
        for rel, digest in json.loads((folder / "artifact_manifest.json").read_bytes()).items():
            if sha(folder / rel) != digest:
                raise ValueError(f"Evidence artifact changed: {folder / rel}")
        local_inputs = folder / "local_inputs.json"
        inputs = (
            json.loads(local_inputs.read_bytes())
            if local_inputs.exists()
            else json.loads((folder / "capture_config.json").read_bytes())["local_input_sha256"]
        )
        for rel, digest in inputs.items():
            if sha(ROOT / rel) != digest:
                raise ValueError(f"Evidence inputs changed; rebuild {kind}: {rel}")
        shutil.copytree(folder, output / name)
        evidence[kind] = {"original": folder.relative_to(ROOT).as_posix(), "local_copy": name}
        if kind == "dataflow":
            live_proofs = json.loads((folder / "summary.json").read_bytes())[
                "representative_inclusion_proofs"
            ]
        image_name = "experiment_data_flow.png" if kind == "experiment_flow" else "data_flow.png"
        figures.append((folder, image_name, picture, source_name, scope))
    figures.sort(key=lambda row: row[2])
    index = []
    for folder, source_name, destination, data_name, scope in figures:
        source, data = folder / source_name, folder / data_name
        shutil.copyfile(source, output / destination)
        data_destination = Path(destination).stem + "_source" + data.suffix
        shutil.copyfile(data, output / data_destination)
        if source.with_suffix(".svg").is_file():
            shutil.copyfile(source.with_suffix(".svg"), (output / destination).with_suffix(".svg"))
        index.append(
            {
                "figure": destination,
                "local_source_table": data_destination,
                "original_figure": source.relative_to(ROOT).as_posix(),
                "figure_sha256": sha(source),
                "original_data": data.relative_to(ROOT).as_posix(),
                "data_sha256": sha(data),
                "scope": scope,
            }
        )
    tables = [
        (scoring, "policy_summary.csv", "BANG_01_WORKLOAD.csv"),
        (evaluation, "reference_policy_metrics.csv", "BANG_02_THAM_CHIEU_THUONG_HIEU.csv"),
        (evaluation, "target_retrieval_metrics.csv", "BANG_03_TRUY_HOI_TUNG_THUONG_HIEU.csv"),
        (evaluation, "target_retrieval_macro.csv", "BANG_04_TRUY_HOI_MACRO.csv"),
        (evaluation, "paired_policy_differences.csv", "BANG_05_CHENH_LECH_GHEP_CAP.csv"),
        (evaluation, "source_flow.csv", "BANG_06_LUONG_DU_LIEU.csv"),
        (diagnostics, "policy_transition_counts.csv", "BANG_07_CHUYEN_TRANG_THAI.csv"),
        (diagnostics, "signal_counts.csv", "BANG_08_VI_TRI_TOKEN.csv"),
    ]
    if paper:
        tables.append((paper, "table2_comparison.csv", "BANG_09_TAI_HIEN_PAPER.csv"))
    if operations:
        tables.extend(
            [
                (operations, "replay_costs.csv", "BANG_10_CHI_PHI_REPLAY.csv"),
                (operations, "observed_decision_latency.csv", "BANG_11_DO_TRE_QUYET_DINH.csv"),
            ]
        )
    if ct_reviews:
        tables.append((ct_reviews, "ct_precision_bounds.csv", "BANG_12_CT_NHAN_THIEU.csv"))
    if prospective:
        shutil.copyfile(prospective / "summary.json", output / "TAP_THU_SAU_KHOA_PHUONG_PHAP.json")
        shutil.copyfile(
            prospective / "registered_protocol.json", output / "GIAO_THUC_TRUOC_KHI_THU.json"
        )
    for folder, source_name, destination in tables:
        shutil.copyfile(folder / source_name, output / destination)
    with (output / "NGUON_HINH.csv").open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(index[0]))
        writer.writeheader()
        writer.writerows(index)
    paragraphs = [
        "DT037 — HÌNH VÀ BẢNG CHO BÁO CÁO",
        "",
        "Gói này sao chép nguyên hình và bảng từ các phiên chạy đã kiểm checksum; không điền lại số liệu bằng tay.",
        "NGUON_HINH.csv chỉ rõ bảng nguồn, đường dẫn gốc, checksum và phạm vi của từng hình.",
        "",
        "GỢI Ý TRÌNH BÀY",
        "1. Nêu bài toán, CT và giới hạn danh mục 10 thương hiệu.",
        "2. Giới thiệu dữ liệu thật và luồng lọc (BANG_06). Google CT trong mẫu là lịch sử chỉ đọc; ngày tải khác thời điểm leaf.",
        "3. Giải thích B0, B1, B1_U, B1_S, B2 và cách giữ riêng danh tính DNS với biểu diễn so sánh.",
        "4. Dùng hình 01–02 để nói về số tên và số nhóm cần xem xét, không gọi là số phát hiện đúng.",
        "5. Dùng hình 03–05 để nói về đối chiếu thương hiệu nguồn trên 544 cặp tham chiếu sau chuẩn hóa.",
        "6. Hình 06 chỉ đo truy hồi thương hiệu trong 466 hostname nhất quán trong snapshot. Macro gồm 8 query có tham chiếu; GitHub/Spotify để NA.",
        "7. Hình 07 giữ cả lợi ích và tổn thất: B1→B2 có 40 cặp mới khớp, 15 cặp mất khớp, tăng ròng 25; không phải 40 vụ phishing được xác minh.",
        "8. Hình 08 chỉ là vị trí token trong chuỗi. Không thấy token nguyên vẹn không có nghĩa tên miền không look-alike.",
        "",
        "CÁC GIỚI HẠN PHẢI NÓI",
        "Các snapshot đã được khám phá; chưa phải một tập test độc lập chưa xem.",
        "PhishTank gán nhãn URL và thương hiệu được báo cáo, không xác nhận mọi nội dung trên hostname.",
        "Chưa có nhãn người duyệt độc lập cho CT: precision@k thực địa và nDCG bằng nhãn người vẫn chưa tính. Không dùng P@k hình06 thay thế.",
        "Ngưỡng 0,8 là minh họa, chưa tối ưu. CI bootstrap mô tả biến thiên trong tập tham chiếu, không chứng minh vượt paper.",
        "Trong 544 cặp tham chiếu phù hợp không có hostname IDN: chưa dùng các cải thiện ở tập này để kết luận phát hiện IDN đồng hình tốt hơn.",
        "Ba tiến trình ở bước 09 đo tính xác định và chi phí, không thay cross-validation chất lượng. Chưa có time-to-alert từ các phép chạy batch.",
        "",
        "PHIẾU DUYỆT CT",
        str(evaluation / "review_packet"),
        "Có 94 hồ sơ, hai phiếu A/B còn trống. Sao chép phiếu để người thật điền, giữ nguyên gói nguồn. Không điền hai vai AI thành hai người.",
        "",
        "BẰNG CHỨNG LUỒNG DỮ LIỆU",
        json.dumps(evidence, ensure_ascii=False, indent=2),
        "Hình00 là luồng snapshot thực nghiệm: 3.072 mục CT và42.164 hồ sơ URL PhishTank. Đọc CHUNG_CU_SNAPSHOT/HUONG_DAN_TRUY_VET.txt.",
        "Hình09 là phiên polling riêng ngày11/12. Đọc CHUNG_CU_PHIEN_THU/HUONG_DAN_CHUNG_CU.txt; số đếm của phiên nhỏ khác số liệu thực nghiệm.",
        f"Chữ ký STH và proof chỉ xác nhận phạm vi đã ghi rõ. Có ba leaf đại diện trong snapshot và {live_proofs} proof đại diện trong phiên thu được đóng gói; không tuyên bố toàn bộ các leaf đều có proof riêng.",
        "Các mốc tải là nhật ký của máy. Leaf timestamp, thời điểm tải snapshot và thời điểm lấy proof được giữ riêng; không gọi chúng là thời điểm tấn công.",
        "",
        "PHẦN BỔ SUNG CUỐI KỲ",
        "Hình10 tái hiện quy tắc biểu quyết trên 10 thông báo thật; 9 đủ quorum; ma trận7/1/1/0. Không gọi đó là toàn bộ dữ liệu của tác giả.",
        "Hình11 và BANG10–11 tách độ trễ quyết định quan sát khỏi chi phí phát lại. Độ trễ cảnh báo ở đây là cờ quyết định trong chương trình, chưa gồm thông báo ra người dùng/polling/proof.",
        "BANG12 giữ precision/nDCG người duyệt còn thiếu. Khoảng dưới/trên do nhãn thiếu không phải confidence interval.",
        "GIAO_THUC_TRUOC_KHI_THU và TAP_THU_SAU_KHOA_PHUONG_PHAP mô tả tập CT mới đã lọc thời gian/nhóm. Đây chưa phải số đo chất lượng nếu chưa có nhãn người.",
        "",
        "CÁC PHIÊN NGUỒN",
        str(scoring),
        str(evaluation),
        str(diagnostics),
    ]
    (output / "DOC_TRUOC_KHI_TRINH_BAY.txt").write_text(
        "\n".join(paragraphs) + "\n", encoding="utf-8"
    )
    manifest = {
        p.relative_to(output).as_posix(): sha(p) for p in sorted(output.rglob("*")) if p.is_file()
    }
    (output / "artifact_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (container / "latest.json").write_text(
        json.dumps({"session": session, "output": output.relative_to(ROOT).as_posix()}, indent=2),
        encoding="utf-8",
    )
    archive = shutil.make_archive(str(output), "zip", root_dir=output)
    (container / f"{session}.zip.sha256").write_text(
        sha(Path(archive)) + "  " + Path(archive).name + "\n", encoding="utf-8"
    )
    print("HOAN THANH")
    print("Figures:", len(figures), "| tables:", len(tables))
    print("Presentation assets:", output)
    print("ZIP:", archive)


if __name__ == "__main__":
    main()
