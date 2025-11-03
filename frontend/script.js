const startBtn = document.getElementById("start-btn");
const targetInput = document.getElementById("target-input");
const statusDiv = document.getElementById("status");
const resultsSec = document.getElementById("results");
const summaryDiv = document.getElementById("summary");
const portsDiv = document.getElementById("ports");
const sslDiv = document.getElementById("ssl");
const whoisDiv = document.getElementById("whois");
const cvesDiv = document.getElementById("cves");
const reportLink = document.getElementById("report-link");

async function createScan(target) {
  statusDiv.textContent = "Queueing scan...";
  const res = await fetch("/api/scan", {
    method: "POST",
    headers: {"Content-Type":"application/json"},
    body: JSON.stringify({target})
  });
  const data = await res.json();
  return data.scan_id;
}

async function pollScan(scan_id) {
  statusDiv.textContent = "Running scan...";
  while (true) {
    const res = await fetch(`/api/scan/${scan_id}`);
    const data = await res.json();
    if (data.status === "done") return data;
    if (data.status === "error") throw new Error(data.error || "Scan failed");
    await new Promise(r => setTimeout(r, 1500));
  }
}

function renderResults(data) {
  resultsSec.classList.remove("hidden");
  summaryDiv.innerHTML = `<h3>Summary</h3><pre>${data.result.summary}</pre>`;
  const ports = data.result.ports;
  portsDiv.innerHTML = `<h3>Ports</h3><pre>${JSON.stringify(ports,null,2)}</pre>`;
  sslDiv.innerHTML = `<h3>SSL</h3><pre>${JSON.stringify(data.result.ssl,null,2)}</pre>`;
  whoisDiv.innerHTML = `<h3>WHOIS</h3><pre>${JSON.stringify(data.result.whois,null,2)}</pre>`;
  cvesDiv.innerHTML = `<h3>CVE Hints</h3><pre>${JSON.stringify(data.result.cves,null,2)}</pre>`;
  reportLink.href = `/${data.report}`;
}

startBtn.addEventListener("click", async () => {
  const t = targetInput.value.trim();
  if (!t) { alert("Enter a target"); return; }
  try {
    const id = await createScan(t);
    const data = await pollScan(id);
    statusDiv.textContent = "Scan complete";
    renderResults(data);
  } catch (e) {
    statusDiv.textContent = "Scan failed";
    alert("Scan failed: " + e.message);
  }
});
