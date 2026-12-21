"use strict";
const $ = id => document.getElementById(id);
let token = '',
  cases = [],
  selected = '',
  current = null,
  traces = [];
const labelNames = {
  look_alike: 'Có quan hệ look-alike về cách viết / cấu trúc',
  benign_reference: 'Ngữ cảnh tham chiếu hợp lệ, có nguồn',
  lexical_collision: 'Trùng hợp từ ngữ, đã xem đủ hồ sơ',
  verified_official: 'Miền chính thức được xác nhận bằng nguồn',
  uncertain: 'Chưa đủ căn cứ'
};

function node(tag, text, cls) {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = String(text);
  if (cls) el.className = cls;
  return el;
}

function message(text, error = false) {
  $('message').replaceChildren(node('div', text, error ? 'error' : 'success'));
}
async function api(path, body) {
  const response = await fetch(path, body ? {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': token
    },
    body: JSON.stringify(body)
  } : {});
  const value = await response.json();
  if (!response.ok) throw Error(value.error || 'Không đọc được dữ liệu');
  return value;
}

function table(headers, rows) {
  const wrap = node('div', undefined, 'scroll'),
    t = node('table'),
    head = node('tr');
  headers.forEach(x => head.append(node('th', x)));
  const th = node('thead');
  th.append(head);
  t.append(th);
  const body = node('tbody');
  rows.forEach(row => {
    const tr = node('tr');
    row.forEach(x => tr.append(node('td', x)));
    body.append(tr);
  });
  t.append(body);
  wrap.append(t);
  return wrap;
}
document.querySelectorAll('[data-tab]').forEach(button => button.addEventListener('click', () => {
  document.querySelectorAll('.tab').forEach(x => x.hidden = x.id !== button.dataset.tab);
  document.querySelectorAll('[data-tab]').forEach(x => x.classList.toggle('active', x ===
    button));
}));
async function loadEvidence() {
  const data = await api('/api/evidence');
  const frozen = data.experiment_flow?.counts || {},
    live = data.dataflow?.counts || {};
  [
    ['Mục CT thực nghiệm', frozen.ct_entries],
    ['Hostname CT để so sánh', frozen.ct_candidates],
    ['Hồ sơ URL PhishTank', frozen.pt_raw_urls],
    ['Mục CT phiên thu mới', live.entries_received_from_API]
  ].forEach(([title, value]) => {
    const card = node('div', undefined, 'card');
    card.append(node('strong', value === undefined ? 'Chưa có' : Number(value).toLocaleString(
      'vi-VN')), node('p', title));
    $('counts').append(card);
  });
  traces = data.experiment_flow?.trace || [];
  traces.forEach((item, index) => {
    const opt = node('option', item.operator + ' · leaf ' + item.leaf_index);
    opt.value = index;
    $('traceChoice').append(opt);
  });
  if (traces.length) $('trace').textContent = JSON.stringify(traces[0], null, 2);
}
$('traceChoice').addEventListener('change', () => {
  $('trace').textContent = JSON.stringify(traces[Number($('traceChoice').value)], null, 2);
});
$('scoreForm').addEventListener('submit', async event => {
  event.preventDefault();
  try {
    const result = await api('/api/score', {
      domain: $('domain').value.trim()
    });
    $('normalized').textContent = JSON.stringify(result.normalized, null, 2);
    $('scoreRows').replaceChildren();
    result.scores.forEach(row => {
      const tr = node('tr');
      const cells = [
        row.policy,
        row.brand,
        Number(row.priority_score).toFixed(4),
        Number(row.registered_levenshtein).toFixed(4),
        row.policy === 'B0' ? 'Không dùng' : Number(row.registered_jaro_winkler).toFixed(4),
        Number(row.subdomain_signal).toFixed(4),
        row.catalog_domain_match ? 'Có' : 'Không',
        row.review_flag ? 'Có' : 'Không',
        row.reason
      ];
      cells.forEach(value => tr.append(node('td', value)));
      $('scoreRows').append(tr);
    });
    $('scoreDetails').textContent = JSON.stringify(result, null, 2);
    $('scoreResult').hidden = false;
    message('Đã phân tích chuỗi. Kết quả này không được đưa vào dữ liệu thực nghiệm.');
  } catch (error) {
    message(error.message, true);
  }
});
document.querySelectorAll('[data-example]').forEach(button => button.addEventListener('click',
() => {
  $('domain').value = button.dataset.example;
  $('scoreForm').requestSubmit();
}));

function renderCases() {
  const query = $('search').value.toLowerCase();
  $('caseList').replaceChildren();
  cases.filter(row => (!$('onlyMissing').checked || !row.saved) && (!query || (row.brand + ' ' + row
    .registered_domain).toLowerCase().includes(query))).forEach(row => {
    const button = node('button', undefined, row.case_id === selected ? 'selected' : '');
    button.append(node('strong', row.brand + (row.saved ? ' · đã lưu' : '')), node('span', row
      .registered_domain), node('span', row.host_count + ' hostname'));
    button.addEventListener('click', () => loadCase(row.case_id));
    $('caseList').append(button);
  });
  $('progress').textContent = cases.filter(r => r.saved).length + '/' + cases.length +
    ' hồ sơ đã lưu · phiếu ' + $('slot').value;
}
async function loadCases() {
  cases = await api('/api/cases?slot=' + $('slot').value);
  $('export').href = '/api/export?slot=' + $('slot').value;
  renderCases();
  if (selected) await loadCase(selected);
}

function field(title, control) {
  const label = node('label', undefined, 'field');
  label.append(node('span', title), control);
  return label;
}
async function loadCase(id) {
    try {
      selected = id;
      current = await api('/api/case?id=' + encodeURIComponent(id) + '&slot=' + $('slot').value);
      renderCases();
      const c = current,
        p = $('casePanel');
      p.replaceChildren(node('h3', c.brand + ' / ' + c.registered_domain), node('p', 'Hồ sơ ' + c
        .case_id + ' · ' + c.host_count +
        ' hostname. Câu hỏi: có quan hệ look-alike với thương hiệu ' + c.brand + ' không?'));
      p.append(table(['Hostname ASCII', 'Hiển thị Unicode', 'Quan sát đúng tên',
        'Quan sát wildcard'], c.hosts.map(h => [h.domain_ascii, h.domain_unicode, h
        .has_exact_observation, h.has_wildcard_observation
      ])));
      const details = node('details'),
        summary = node('summary', 'Nguồn CT: bản ghi, thời điểm và checksum');
      details.append(summary, table(['Tên DNS trong SAN', 'Nhà vận hành / leaf', 'Thời điểm CT',
        'Tệp gốc / SHA-256'
      ], c.sources.map(s => [s.dns_name, s.operator + ' / ' + s.leaf_index, s
        .ct_timestamp_utc, s.source_file + '\n' + s.source_sha256
      ])));
      p.append(details);
      const own = c.own_record || {};
      if (own.reviewer_id) $('reviewerId').value = own.reviewer_id;
      const label = node('select');
      label.id = 'label';
      const blank = node('option', '— Chọn sau khi xem hồ sơ —');
      blank.value = '';
      label.append(blank);
      Object.entries(labelNames).forEach(([key, text]) => {
        const option = node('option', text);
        option.value = key;
        label.append(option);
      });
      label.value = own.label || '';
      const witness = node('select');
      witness.id = 'witness';
      const none = node('option', 'Chọn hostname làm căn cứ cho nhãn look-alike');
      none.value = '';
      witness.append(none);
      c.hosts.forEach(h => {
        const o = node('option', h.domain_ascii);
        o.value = h.domain_ascii;
        witness.append(o);
      });
      witness.value = own.witness_host || '';
      const evidence = node('textarea');
      evidence.id = 'evidenceInput';
      evidence.maxLength = 4000;
      evidence.placeholder =
        'Tệp CT / hostname làm căn cứ; với miền chính thức hoặc tham chiếu hợp lệ, ghi nguồn HTTPS của tổ chức.';
      evidence.value = own.evidence || '';
      const notes = node('textarea');
      notes.id = 'notes';
      notes.maxLength = 4000;
      notes.placeholder =
        'Chỉ rõ phần tên đăng ký, nhãn phụ, ký tự giống nhau hoặc điều còn thiếu. Không suy ra ý định độc hại từ điểm.';
      notes.value = own.notes || '';
      p.append(field('Nhãn đánh giá', label), field('Hostname làm căn cứ nếu chọn look-alike',
        witness), field('Bằng chứng (ít nhất 10 ký tự)', evidence), field(
        'Lập luận / giới hạn (ít nhất 10 ký tự)', notes));
      const checks = node('div', undefined, 'checks');
      [
        ['rosterReviewed', 'Tôi đã xem toàn bộ danh sách hostname của nhóm.', own.roster_reviewed],
        ['humanDeclaration',
          'Tôi là người thật đang tự đánh giá hồ sơ này; tôi chưa xem nhãn của người còn lại.',
          false
        ]
      ].forEach(([key, text, checked]) => {
        const l = node('label'),
          box = node('input');
        box.type = 'checkbox';
        box.id = key;
        box.checked = Boolean(checked);
        l.append(box, document.createTextNode(' ' + text));
        checks.append(l);
      });
      p.append(checks);
      const save = node('button', 'Lưu đánh giá của tôi');
      save.addEventListener('click', async () => {
        save.disabled = true;
        try {
          await api('/api/review', {
            case_id: c.case_id,
            slot: $('slot').value,
            reviewer_id: $('reviewerId').value,
            label: label.value,
            witness_host: witness.value,
            evidence: evidence.value,
            notes: notes.value,
            roster_reviewed: $('rosterReviewed').checked,
            human_declaration: $('humanDeclaration').checked,
            expected_revision: own.revision || 0
          });
          message(
            'Đã lưu đánh giá và lịch sử sửa. Chưa đủ hai phiếu đồng thuận thì nhãn vẫn được giữ là chưa biết.'
            );
          await loadCases();
        } catch (error) {
          message(error.message, true);
        } finally {
          save.disabled = false;
        }
      });
      p.append(save, node('p',
        'Không có điểm thuật toán hoặc câu trả lời người còn lại trong hồ sơ này.', 'muted'));
    } catch (error) {
      message(error.message, true);
    }
  }
  ['search', 'onlyMissing'].forEach(id => $(id).addEventListener('input', renderCases));
$('slot').addEventListener('change', async () => {
  $('reviewerId').value = '';
  try {
    await loadCases();
  } catch (error) {
    message(error.message, true);
  }
});
(async () => {
  try {
    const bootstrap = await api('/api/bootstrap');
    token = bootstrap.csrf_token;
    await Promise.all([loadEvidence(), loadCases()]);
  } catch (error) {
    message(error.message, true);
  }
})();
