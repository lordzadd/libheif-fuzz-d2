// Replay a `script -t` recording (session.raw + timing.txt) in xterm.js at its
// real speed and record it to video with Playwright (D4 demo video). Usage:
//   node harness/d3/tools/render_demo_video.js <rec dir> <dir with npm @xterm/xterm@5.5.0> <out dir>
// then: ffmpeg -ss 0.9 -i <out>/*.webm -c:v libx264 -crf 20 -pix_fmt yuv420p -an docs/D4-demo.mp4
// Recording: TERM=xterm-256color script -q -t 2> timing.txt -c "bash scripts/record_demo.sh" session.raw
const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const [recDir, xtermDir, outDir] = process.argv.slice(2);
const raw = fs.readFileSync(path.join(recDir, 'session.raw'));
const timing = fs.readFileSync(path.join(recDir, 'timing.txt'), 'utf8')
  .trim().split('\n').map(l => l.trim().split(/\s+/).map(Number));
const total = timing.reduce((s, t) => s + t[0], 0);
const xtermJs = fs.readFileSync(path.join(xtermDir, 'node_modules/@xterm/xterm/lib/xterm.js'), 'utf8');
const xtermCss = fs.readFileSync(path.join(xtermDir, 'node_modules/@xterm/xterm/css/xterm.css'), 'utf8');

const html = `<!doctype html><html><head><meta charset="utf-8">
<style>${xtermCss}
html,body{margin:0;background:#15192B;height:100%;}
#wrap{position:absolute;left:50%;top:50%;transform:translate(-50%,-50%);}
</style></head><body><div id="wrap"><div id="t"></div></div>
<script>${xtermJs}</script>
<script>
const term = new Terminal({cols:112, rows:32, fontSize:26, lineHeight:1.15,
  fontFamily:'DejaVu Sans Mono, Liberation Mono, monospace',
  theme:{background:'#15192B', foreground:'#E8E6E1', cursor:'#15192B'}});
term.open(document.getElementById('t'));
window.ready = true;
window.play = (b64, timing) => {
  const bytes = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  let off = 0, t = 0;
  for (const [delay, n] of timing) {
    t += delay * 1000;
    const chunk = bytes.subarray(off, off + n); off += n;
    setTimeout(() => term.write(chunk), t);
  }
};
</script></body></html>`;

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({
    viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 1,
    recordVideo: { dir: outDir, size: { width: 1920, height: 1080 } },
  });
  const page = await ctx.newPage();
  await page.setContent(html);
  await page.waitForFunction(() => window.ready === true);
  await page.waitForTimeout(800);
  const t0 = Date.now();
  await page.evaluate(([b64, tm]) => window.play(b64, tm), [raw.toString('base64'), timing]);
  await page.waitForTimeout(total * 1000 + 1500);
  const video = page.video();
  await ctx.close();
  await browser.close();
  console.log(JSON.stringify({ video: await video.path(), session_s: total,
    played_s: (Date.now() - t0) / 1000 }));
})();
