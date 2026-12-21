"use strict";

const monitorStateNames = {
  new: "Mới",
  reviewed: "Đã xem",
  uncertain: "Chưa đủ căn cứ"
};
const monitorPhaseNames = {
  not_started: "Chưa chạy",
  starting: "Đang khởi tạo",
  running: "Đang đọc CT",
  stopping: "Đang dừng sau yêu cầu hiện tại",
  stopped: "Đã dừng",
  paused: "Đã đọc xong lượt này",
  paused_with_errors: "Lượt này có lỗi nguồn cần kiểm tra",
  replay_complete: "Đã phát lại hết bản lưu",
  error: "Có lỗi cần kiểm tra"
};
let monitorOffset = 0;
let monitorRefreshing = false;

function monitorMode() {
  return $("monitorMode").value;
}

function monitorQuery() {
  return "mode=" + monitorMode();
}

function renderMonitorCards(data) {
  $("monitorCards").replaceChildren();
  for (const [title, value] of [
      ["Mục CT đã ghi", data.entries],
      ["Hostname đã gặp", data.unique_hosts],
      ["Cảnh báo riêng biệt", data.alerts],
      ["Cảnh báo mới chưa xem", data.states.new || 0]
    ]) {
    const card = node("div", undefined, "card");
    card.append(node("strong", Number(value).toLocaleString("vi-VN")), node("p", title));
    $("monitorCards").append(card);
  }
  $("monitorPhase").textContent = monitorPhaseNames[data.worker.phase] || data.worker.phase;
  $("monitorError").replaceChildren();
  const error = data.worker.error || data.worker.last_error;
  if (error) $("monitorError").append(node("div", error, "error"));
  $("monitorMode").disabled = data.worker.running;
  $("monitorOnce").disabled = data.worker.running;
  $("monitorStart").disabled = data.worker.running;
  $("monitorStop").disabled = !data.worker.running;
  $("monitorExport").href = "/api/monitor/export?" + monitorQuery();
  $("monitorScope").textContent = monitorMode() === "replay" ?
    "Đang dùng bản CT thật đã lưu: " + data.replay_capture +
    ". Không gọi mạng; giữ riêng thời điểm CT/ngày tải gốc với lúc phát lại. Bản lưu có log Google lịch sử readonly." :
    "Chỉ đọc API CT công khai của các log usable. Lần đầu bắt đầu từ tối đa 64 mục cuối; các lần sau tiếp tục cursor đã lưu. Không truy cập website ứng viên. Đọc được qua API hôm nay chưa có nghĩa chứng thư vừa được cấp hôm nay.";
}

function renderMonitorCursors(data) {
  const rows = data.logs.map(log => [log.operator, log.definition.state_name, log.first_index,
    log.next_index, log.head.tree_size, log.backlog, log.last_poll_at, log.last_error || "—"
  ]);
  $("monitorCursors").replaceChildren(rows.length ?
    table(["Nhà vận hành", "Trạng thái nguồn", "Bắt đầu", "Đọc tiếp tại", "Tree size đã kiểm",
      "Chưa đọc", "Lần cuối (UTC)", "Lỗi cuối"
    ], rows) :
    node("p", "Chưa khởi tạo cursor. Bấm Đọc tiếp 1 lượt hoặc Chạy."));
  $("monitorRuntime").textContent = JSON.stringify({
    worker: data.worker,
    database: data.database,
    parse_errors: data.parse_errors,
    batches: data.batches
  }, null, 2);
}

function renderMonitorAlerts(result) {
  const wrapper = node("div", undefined, "scroll");
  const grid = node("table");
  const header = node("tr");
  ["Tên miền", "Thương hiệu gần nhất", "Điểm B2", "Lượt DNS gặp", "Trạng thái", "Thao tác"].forEach(
    value => header.append(node("th", value)));
  const head = node("thead");
  head.append(header);
  grid.append(head);
  const body = node("tbody");
  for (const alert of result.items) {
    const row = node("tr");
    [alert.domain_ascii, alert.brand, Number(alert.score).toFixed(4), alert.occurrences,
      monitorStateNames[alert.state]
    ].forEach(value => row.append(node("td", value)));
    const action = node("td");
    const button = node("button", "Xem hồ sơ");
    button.addEventListener("click", () => openMonitorAlert(alert.id));
    action.append(button);
    row.append(action);
    body.append(row);
  }
  grid.append(body);
  wrapper.append(grid);
  $("monitorAlerts").replaceChildren(result.items.length ? wrapper : node("p",
    "Chưa có cảnh báo phù hợp bộ lọc. Không tự tạo cảnh báo để làm đầy bảng."));
  $("monitorPrev").disabled = monitorOffset === 0;
  $("monitorNext").disabled = monitorOffset + result.limit >= result.total;
  $("monitorPage").textContent = result.total ?
    `${monitorOffset + 1}–${monitorOffset + result.items.length} / ${result.total}` : "0 cảnh báo";
}

async function refreshMonitor() {
  if (monitorRefreshing) return;
  monitorRefreshing = true;
  try {
    const [status, alerts] = await Promise.all([
      api("/api/monitor/status?" + monitorQuery()),
      api("/api/monitor/alerts?" + monitorQuery() + "&state=" + $("monitorFilter").value +
        "&offset=" + monitorOffset)
    ]);
    renderMonitorCards(status);
    renderMonitorCursors(status);
    renderMonitorAlerts(alerts);
  } catch (error) {
    message(error.message, true);
  } finally {
    monitorRefreshing = false;
  }
}

async function openMonitorAlert(identity) {
  try {
    const alert = await api("/api/monitor/alert?" + monitorQuery() + "&id=" + identity);
    const observation = alert.first_observation;
    const panel = $("monitorDetail");
    panel.replaceChildren(node("h3", alert.domain_ascii + " / " + alert.brand),
      node("p", "Được ưu tiên theo " + alert.policy + " vì " + alert.reason +
        ". Đây chưa phải kết luận giả mạo."));
    panel.append(table(["Phương án", "Thương hiệu", "Điểm", "Levenshtein", "Jaro–Winkler",
        "Tín hiệu nhãn phụ"
      ],
      ["B0", "B1", "B1_U", "B1_S", "B2"].map(policy => observation.scores[policy]).map(
        score => [score.policy, score.brand, Number(score
            .priority_score).toFixed(4),
          Number(score.registered_levenshtein).toFixed(4), score.policy === "B0" ?
          "Không dùng" : Number(score.registered_jaro_winkler).toFixed(4), Number(score
            .subdomain_signal).toFixed(4)
        ])));
    const evidence = node("pre");
    evidence.textContent = JSON.stringify({
      ct_timestamp_utc: observation.ct_timestamp_utc,
      received_at_utc: observation.received_at_utc,
      queued_at_utc: alert.first_seen_at,
      normalized: observation.normalized,
      provenance: observation.provenance
    }, null, 2);
    panel.append(node("h3", "Nguồn và mốc thời gian"),
      node("p", observation.provenance.leaf_inclusion_verified ?
        "Leaf của hồ sơ này có inclusion proof đã kiểm. Chữ ký/proof không xác minh ý định website." :
        "Bản lưu chỉ có proof cho leaf đại diện của lô; hồ sơ này chưa có proof riêng. Phản hồi gốc và checksum vẫn được giữ để truy vết."
      ), evidence);
    const state = node("select");
    state.id = "monitorAlertState";
    for (const [value, label] of Object.entries(monitorStateNames)) {
      const option = node("option", label);
      option.value = value;
      state.append(option);
    }
    state.value = alert.state;
    const notes = node("textarea");
    notes.id = "monitorAlertNotes";
    notes.maxLength = 2000;
    notes.value = alert.notes;
    notes.placeholder = "Ghi chú theo dõi công việc; không tự động trở thành nhãn nghiên cứu.";
    const save = node("button", "Lưu trạng thái theo dõi");
    save.addEventListener("click", async () => {
      save.disabled = true;
      try {
        await api("/api/monitor/state", {
          mode: monitorMode(),
          id: identity,
          state: state.value,
          notes: notes.value,
          revision: alert.revision
        });
        message(
          "Đã lưu trạng thái hàng đợi. Phiếu và nhãn đánh giá nghiên cứu không bị thay đổi."
        );
        await openMonitorAlert(identity);
        await refreshMonitor();
      } catch (error) {
        message(error.message, true);
      } finally {
        save.disabled = false;
      }
    });
    panel.append(field("Trạng thái công việc", state), field("Ghi chú riêng", notes), save);
  } catch (error) {
    message(error.message, true);
  }
}

async function startMonitor(once) {
  try {
    await api("/api/monitor/start", {
      mode: monitorMode(),
      once
    });
    message(monitorMode() === "replay" ? "Đang tiếp tục từ vị trí đã lưu trong bản CT thật." :
      "Đã bắt đầu đọc API CT công khai. Có thể bấm Dừng; không có website ứng viên nào được truy cập."
    );
    await refreshMonitor();
  } catch (error) {
    message(error.message, true);
  }
}

$("monitorOnce").addEventListener("click", () => startMonitor(true));
$("monitorStart").addEventListener("click", () => startMonitor(false));
$("monitorStop").addEventListener("click", async () => {
  try {
    await api("/api/monitor/stop", {});
    await refreshMonitor();
  } catch (error) {
    message(error.message, true);
  }
});
$("monitorRefresh").addEventListener("click", refreshMonitor);
$("monitorMode").addEventListener("change", () => {
  monitorOffset = 0;
  $("monitorDetail").replaceChildren(node("p", "Chọn hồ sơ của nguồn đang xem."));
  refreshMonitor();
});
$("monitorFilter").addEventListener("change", () => {
  monitorOffset = 0;
  refreshMonitor();
});
$("monitorPrev").addEventListener("click", () => {
  monitorOffset = Math.max(0, monitorOffset - 50);
  refreshMonitor();
});
$("monitorNext").addEventListener("click", () => {
  monitorOffset += 50;
  refreshMonitor();
});
document.querySelector('[data-tab="monitor"]').addEventListener("click", refreshMonitor);
setInterval(() => {
  if (!$("monitor").hidden) refreshMonitor();
}, 1500);
