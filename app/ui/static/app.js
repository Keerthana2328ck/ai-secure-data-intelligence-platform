const form = document.getElementById("analyzeForm");
const resultSection = document.getElementById("result");

const summaryEl = document.getElementById("summary");
const riskLevelEl = document.getElementById("riskLevel");
const riskScoreEl = document.getElementById("riskScore");
const unusualEl = document.getElementById("unusual");
const themesEl = document.getElementById("themes");
const findingsEl = document.getElementById("findings");

function elText(tag, text, className) {
  const e = document.createElement(tag);
  if (className) e.className = className;
  e.textContent = text;
  return e;
}

function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function setRiskLevel(level) {
  riskLevelEl.textContent = level || "-";
  const levels = {
    Critical: "var(--danger)",
    High: "var(--warn)",
    Medium: "var(--med)",
    Low: "var(--low)",
  };
  const color = levels[level] || "rgba(233, 238, 247, 0.7)";
  riskLevelEl.style.color = color;
}

function renderList(ul, items) {
  clearNode(ul);
  if (!items || items.length === 0) {
    ul.appendChild(elText("li", "None detected"));
    return;
  }
  for (const item of items) {
    ul.appendChild(elText("li", item));
  }
}

function confidenceBadge(confidence) {
  const pct = Math.round((confidence || 0) * 100);
  return elText("span", `Confidence: ${pct}%`, "badge");
}

function renderFindings(grouped) {
  clearNode(findingsEl);
  const types = Object.keys(grouped || {});
  if (types.length === 0) {
    findingsEl.appendChild(elText("div", "No findings."));
    return;
  }

  for (const type of types) {
    const list = grouped[type] || [];
    const typeBox = document.createElement("div");
    typeBox.className = "findingType";

    const head = document.createElement("div");
    head.className = "head";

    const title = document.createElement("strong");
    title.textContent = type;

    const count = document.createElement("span");
    count.className = "badge";
    count.textContent = `${list.length} item(s)`;

    head.appendChild(title);
    head.appendChild(count);

    typeBox.appendChild(head);

    const itemsWrap = document.createElement("div");
    itemsWrap.className = "findingList";

    for (const f of list) {
      const item = document.createElement("div");
      item.className = "findingItem";

      const t = document.createElement("div");
      t.className = "t";
      t.textContent = f.title || f.finding_type || "Finding";

      const m = document.createElement("div");
      m.className = "m";
      const ev = f.evidence || {};
      const loc =
        ev.line_start != null
          ? `line ${ev.line_start}${ev.line_end && ev.line_end !== ev.line_start ? `-${ev.line_end}` : ""}`
          : "line ?"
      const val = f.value_masked ? ` | value: ${f.value_masked}` : "";
      m.textContent = `${loc}${val}`;

      item.appendChild(t);
      item.appendChild(m);

      if (typeof f.confidence === "number") {
        item.appendChild(confidenceBadge(f.confidence));
      }

      itemsWrap.appendChild(item);
    }

    typeBox.appendChild(itemsWrap);
    findingsEl.appendChild(typeBox);
  }
}

async function analyze(payload) {
  const res = await fetch("/analyze", {
    method: "POST",
    body: payload,
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `Request failed: ${res.status}`);
  }
  return await res.json();
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const submitBtn = document.getElementById("submitBtn");
  submitBtn.disabled = true;
  submitBtn.textContent = "Analyzing...";
  try {
    const textInput = document.getElementById("textInput").value || "";
    const fileInput = document.getElementById("fileInput").files;

    const formData = new FormData();

    if (textInput.trim()) formData.set("text", textInput);
    for (const file of fileInput) {
      // backend only supports .log/.txt but we enforce here too
      const name = file.name.toLowerCase();
      if (name.endsWith(".log") || name.endsWith(".txt")) {
        formData.append("files", file);
      }
    }

    const data = await analyze(formData);
    resultSection.hidden = false;

    summaryEl.textContent = data.summary || "";
    setRiskLevel(data.risk?.final_risk_level);
    riskScoreEl.textContent = data.risk?.total_risk_score ?? "-";

    renderList(unusualEl, data.unusual_behavior || []);
    renderList(themesEl, data.themes || []);
    renderFindings(data.findings || {});
  } catch (err) {
    resultSection.hidden = false;
    summaryEl.textContent = "Analysis failed.";
    setRiskLevel("Low");
    riskScoreEl.textContent = "-";
    renderList(unusualEl, []);
    renderList(themesEl, []);
    findingsEl.textContent = err?.message ? err.message : "Unknown error";
  } finally {
    const submitBtn = document.getElementById("submitBtn");
    submitBtn.disabled = false;
    submitBtn.textContent = "Analyze";
  }
});

document.getElementById("clearBtn").addEventListener("click", () => {
  document.getElementById("textInput").value = "";
  document.getElementById("fileInput").value = "";
  resultSection.hidden = true;
  clearNode(summaryEl);
  setRiskLevel("-");
  riskScoreEl.textContent = "-";
  renderList(unusualEl, []);
  renderList(themesEl, []);
  clearNode(findingsEl);
});

