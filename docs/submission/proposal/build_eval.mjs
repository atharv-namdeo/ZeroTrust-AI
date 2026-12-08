// Build ../Security_Evaluation_Report.pdf from eval_report.html + style.css (A4, <= 5 pages, text >= 11 pt).
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';
const here = path.dirname(fileURLToPath(import.meta.url));
const candidates = [process.env.PLAYWRIGHT_NODE_MODULES, '/opt/node-tools/node_modules', path.join(here, 'node_modules')].filter(Boolean);
const root = candidates.find((d) => existsSync(path.join(d, 'playwright')));
const { chromium } = createRequire(path.join(root, 'x.js'))('playwright');
const browser = await chromium.launch();
let failed = false;
try {
  const page = await browser.newPage();
  await page.goto(pathToFileURL(path.join(here, 'eval_report.html')).href, { waitUntil: 'load' });
  await page.evaluate(() => document.fonts.ready);
  const pdf = path.resolve(here, '..', 'Security_Evaluation_Report.pdf');
  await page.pdf({ path: pdf, preferCSSPageSize: true, printBackground: true });
  const small = await page.evaluate(() => { const bad = []; const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n; (n = w.nextNode()); ) { if (!n.nodeValue.trim()) continue; const pt = parseFloat(getComputedStyle(n.parentElement).fontSize) * 0.75; if (pt < 10.99) bad.push(pt.toFixed(2) + ' ' + n.nodeValue.trim().slice(0, 40)); } return bad; });
  const pages = +execFileSync('pdfinfo', [pdf]).toString().match(/Pages:\s+(\d+)/)[1];
  console.log(`evaluation report: ${pages} page(s) (max 5); text below 11pt: ${small.length}`);
  if (pages > 5 || small.length) failed = true;
} finally { await browser.close(); }
process.exit(failed ? 1 : 0);
