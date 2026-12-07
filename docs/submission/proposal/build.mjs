// Build the TaintGate submission PDFs with Chromium (Playwright):
//   ../Technical_Proposal.pdf            from proposal.html + style.css (A4, <= 5 pages, text >= 11 pt)
//   ../Architecture_Diagram.png / .pdf   from ../Architecture_Diagram.svg (hand-written SVG, the source of truth)
// Usage: ./build.sh [--png DIR]   (DIR receives one PNG per proposal page for visual inspection)
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const out = path.resolve(here, '..');
const candidates = [process.env.PLAYWRIGHT_NODE_MODULES, '/opt/node-tools/node_modules', path.join(here, 'node_modules')].filter(Boolean);
const root = candidates.find((d) => existsSync(path.join(d, 'playwright')));
if (!root) { console.error('playwright not found; set PLAYWRIGHT_NODE_MODULES to a node_modules dir containing it'); process.exit(2); }
const { chromium } = createRequire(path.join(root, 'x.js'))('playwright');

const MAX_PAGES = 5, MIN_PT = 11;
const pngArg = process.argv.indexOf('--png');
const pngDir = pngArg > 0 ? path.resolve(process.argv[pngArg + 1]) : null;

const browser = await chromium.launch();
let failed = false;
try {
  // ---- 1. architecture diagram: SVG -> PNG + PDF ---------------------------------------------------------------
  const svgPath = path.join(out, 'Architecture_Diagram.svg');
  const svg = readFileSync(svgPath, 'utf8');
  const vb = svg.match(/viewBox="0 0 (\d+) (\d+)"/);
  const W = +vb[1], H = +vb[2];
  const dp = await browser.newPage({ viewport: { width: W, height: H }, deviceScaleFactor: 3 });
  await dp.goto(pathToFileURL(svgPath).href);
  await dp.screenshot({ path: path.join(out, 'Architecture_Diagram.png'), omitBackground: false });
  await dp.pdf({ path: path.join(out, 'Architecture_Diagram.pdf'), width: `${W}px`, height: `${H}px`, printBackground: true, pageRanges: '1' });
  await dp.close();
  console.log(`diagram: ${W}x${H} -> Architecture_Diagram.png (3x), Architecture_Diagram.pdf`);

  // ---- 2. proposal: HTML -> PDF --------------------------------------------------------------------------------
  const page = await browser.newPage();
  await page.goto(pathToFileURL(path.join(here, 'proposal.html')).href, { waitUntil: 'load' });
  await page.evaluate(() => document.fonts.ready);
  const pdfPath = path.join(out, 'Technical_Proposal.pdf');
  await page.pdf({ path: pdfPath, preferCSSPageSize: true, printBackground: true });

  // ---- 3. checks -------------------------------------------------------------------------------------------------
  const fonts = await page.evaluate(() => {
    const bad = [], seen = new Set();
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n; (n = walker.nextNode()); ) {
      if (!n.nodeValue.trim()) continue;
      const el = n.parentElement, cs = getComputedStyle(el);
      const pt = parseFloat(cs.fontSize) * 0.75;
      seen.add(pt.toFixed(2));
      if (pt < 10.99) bad.push(`${el.tagName.toLowerCase()} ${pt.toFixed(2)}pt: ${n.nodeValue.trim().slice(0, 40)}`);
    }
    return { bad, sizes: [...seen].sort() };
  });
  let pages = 0;
  try { pages = +execFileSync('pdfinfo', [pdfPath]).toString().match(/Pages:\s+(\d+)/)[1]; }
  catch { pages = (readFileSync(pdfPath, 'latin1').match(/\/Type\s*\/Page[^s]/g) || []).length; }
  console.log(`proposal: ${pages} page(s) (max ${MAX_PAGES}); font sizes used (pt): ${fonts.sizes.join(', ')}`);
  if (pages > MAX_PAGES) { console.error(`FAIL: ${pages} pages > ${MAX_PAGES}`); failed = true; }
  if (fonts.bad.length) { console.error(`FAIL: text below ${MIN_PT} pt:\n  ` + fonts.bad.slice(0, 10).join('\n  ')); failed = true; }
  try {   // the PDF's own fonts, as a second opinion (pdffonts lists embedded fonts; sizes are checked above)
    console.log(execFileSync('pdffonts', [pdfPath]).toString().split('\n').slice(2, 8).join('\n'));
  } catch { /* poppler not installed */ }

  // ---- 4. placeholders still to fill -----------------------------------------------------------------------------
  const ph = await page.evaluate(() => [...document.querySelectorAll('.ph')].map((e) => e.textContent));
  console.log(`placeholders still in the proposal (${ph.length}):\n  ` + ph.join('\n  '));

  if (pngDir) {
    mkdirSync(pngDir, { recursive: true });
    execFileSync('pdftoppm', ['-r', '90', '-png', pdfPath, path.join(pngDir, 'page')]);
    console.log(`page images in ${pngDir}`);
  }
} finally {
  await browser.close();
}
process.exit(failed ? 1 : 0);
