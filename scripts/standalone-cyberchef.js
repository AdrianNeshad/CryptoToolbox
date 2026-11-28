// Builds the CyberChef page for the standalone file (see build-standalone.js).
//
// CyberChef normally loads assets/main.js and then, inside its ChefWorker, pulls operation
// modules from `${document location}/modules/<Name>.js`. A standalone srcdoc page has no
// location to load from, so this builder:
//
//   * gzips main.js, the operation modules and the fonts used by "Add Text to Image", and
//     embeds them base64-encoded in one JSON block. A small boot script unpacks them with the
//     browser's own DecompressionStream into blob: URLs and starts main.js from its blob URL;
//   * patches the code (string replacements, each asserted to match exactly once) so the
//     ChefWorker imports modules and the fonts from those blob URLs;
//   * inlines toolbox-theme.js, main.css (with its font as a data: URL) and the images;
//   * leaves out what is not needed: the .gz/.br copies, licence files, the duplicate
//     CyberChef_v11.3.0.html and OCR (Tesseract wasm + language data, ~15 MB). The OCR
//     operation is removed from the category list and its module is replaced by a stub, so
//     picking it via search shows "not included" in the output.
//   * runs CyberChef with updateUrl off (a srcdoc page can't rewrite its URL) and with the
//     toolbox theme as its default theme (localStorage, where CyberChef keeps options, is not
//     available in the sandbox).
//
// The files under tools/CyberChef are only read, never changed.

const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');

const OMIT_MODULES = new Set(['OCR']);

function patchOnce(text, from, to, label) {
    const parts = text.split(from);
    if (parts.length !== 2) {
        throw new Error(`CyberChef patch "${label}": expected exactly 1 match, found ${parts.length - 1}`);
    }
    return parts.join(to);
}

function gzipBase64(buf) {
    return zlib.gzipSync(buf, { level: 9 }).toString('base64');
}

function dataUrl(file, mime) {
    return `data:${mime};base64,${fs.readFileSync(file).toString('base64')}`;
}

// Text that ends up inside an inline <script>/<style> must not close it early.
const noCloseScript = (s) => s.replace(/<\/script/gi, '<\\/script');
const noCloseStyle = (s) => s.replace(/<\/style/gi, '<\\/style');

// Runs in the page, after the body. Unpacks the payload, then starts main.js. main.js
// waits for DOMContentLoaded, which has already fired by then, so it is dispatched again.
const BOOT = `(function () {
    var MIME = { js: 'text/javascript', fnt: 'text/xml', png: 'image/png' };
    function fail(msg) {
        clearInterval(window.loadingMsgsInt);
        var el = document.getElementById('preloader-msg');
        if (el) el.textContent = msg;
        console.error(msg);
    }
    if (typeof DecompressionStream === 'undefined') {
        fail('This browser cannot unpack the built-in CyberChef. Use a current version of Chrome, Edge or Firefox.');
        return;
    }
    var holder = document.getElementById('cc-payload');
    var payload = JSON.parse(holder.textContent);
    holder.parentNode.removeChild(holder);
    function unpack(b64, type) {
        var bin = atob(b64), bytes = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        var stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
        return new Response(stream).arrayBuffer().then(function (buf) {
            return URL.createObjectURL(new Blob([buf], { type: type }));
        });
    }
    var names = Object.keys(payload.files);
    Promise.all(names.map(function (n) {
        return unpack(payload.files[n], MIME[n.split('.').pop()] || 'application/octet-stream');
    })).then(function (urls) {
        var files = {};
        names.forEach(function (n, i) { files[n] = urls[i]; });
        window.__ccFiles = files;
        return unpack(payload.main, 'text/javascript');
    }).then(function (url) {
        payload = null;
        var s = document.createElement('script');
        s.src = url;
        s.onload = function () { document.dispatchEvent(new Event('DOMContentLoaded')); };
        s.onerror = function () { fail('CyberChef could not be started.'); };
        document.body.appendChild(s);
    }).catch(function (e) {
        fail('CyberChef could not be unpacked: ' + e);
    });
})();`;

function buildCyberChefPage(root) {
    const dir = path.join(root, 'tools', 'CyberChef');
    const rd = (rel) => fs.readFileSync(path.join(dir, rel), 'utf8');

    // ---- main.js ----
    let main = rd('assets/main.js');
    // Main thread: hand the blob URLs to every ChefWorker along with its document URL.
    main = patchOnce(main, 'e.postMessage({action:"docURL",data:t})',
        'e.postMessage({action:"docURL",data:t,files:window.__ccFiles||null})', 'docURL (ChefWorker)');
    main = patchOnce(main, 'this.chefWorker.postMessage({action:"docURL",data:e})',
        'this.chefWorker.postMessage({action:"docURL",data:e,files:window.__ccFiles||null})', 'docURL (background ChefWorker)');
    // ChefWorker (its source is a single-quoted string inside main.js: no ' or newlines here).
    main = patchOnce(main, 'case"docURL":self.docURL=r.data;break;',
        'case"docURL":self.docURL=r.data,self.ccFiles=r.files||null;break;', 'ChefWorker docURL handler');
    main = patchOnce(main, 'self.importScripts(`${self.docURL}/modules/${t}.js`)',
        'self.importScripts(self.ccFiles?(self.ccFiles["modules/"+t+".js"]||(function(){throw new Error("The "+t+" operations are not included in the standalone CryptoToolbox.")})()):`${self.docURL}/modules/${t}.js`)',
        'ChefWorker module import');
    main = patchOnce(main, '"Generate Image","Optical Character Recognition","Remove EXIF"',
        '"Generate Image","Remove EXIF"', 'drop OCR from the Multimedia category');
    main = patchOnce(main, 'r.p+"images/file-128x128.png"',
        JSON.stringify(dataUrl(path.join(dir, 'images/file-128x128.png'), 'image/png')), 'file icon');
    main = patchOnce(main, 'updateUrl:!0,showHighlighter', 'updateUrl:!1,showHighlighter', 'updateUrl off');
    main = patchOnce(main, 'theme:"classic",useMetaKey', 'theme:window.__ccTheme||"classic",useMetaKey', 'default theme');

    // ---- operation modules ----
    const files = {};
    const moduleNames = fs.readdirSync(path.join(dir, 'modules'))
        .filter((f) => f.endsWith('.js'))
        .map((f) => f.slice(0, -3))
        .sort();
    const included = [];
    for (const name of moduleNames) {
        if (OMIT_MODULES.has(name)) continue;
        let code = rd(`modules/${name}.js`);
        if (name === 'Ciphers') {
            // forge starts its prime-search workers (RSA key generation) from a path; point it
            // at the embedded copy instead.
            code = patchOnce(code, 'workerScript:"assets/forge/prime.worker.min.js"',
                'workerScript:self.ccFiles&&self.ccFiles["assets/forge/prime.worker.min.js"]||"assets/forge/prime.worker.min.js"',
                'forge prime worker');
        }
        if (name === 'Image') {
            code = patchOnce(code, '(0,Qe.Al)(self.docURL+"/"+_.default)',
                '(0,Qe.Al)(self.ccFiles&&self.ccFiles[_.default]||self.docURL+"/"+_.default)', 'font file');
            code = patchOnce(code, 'CharacterJimp.read(path.join(path.dirname(e),t))',
                'CharacterJimp.read(self.ccFiles&&self.ccFiles["assets/fonts/"+t]||path.join(path.dirname(e),t))', 'font page');
        }
        files[`modules/${name}.js`] = gzipBase64(Buffer.from(code, 'utf8'));
        included.push(name);
    }
    // Left-out modules get a stub, so picking one of their operations (e.g. via search) ends
    // in a clear error in the output instead of a bake that never finishes.
    for (const name of OMIT_MODULES) {
        const stub = `("undefined"==typeof self?{}:self.OpModules||{})[${JSON.stringify(name)}]=new Proxy({},{get:function(){` +
            `return function(){throw new Error(${JSON.stringify(`The ${name} operations are not included in the standalone CryptoToolbox.`)})}}});`;
        files[`modules/${name}.js`] = gzipBase64(Buffer.from(stub, 'utf8'));
    }
    files['assets/forge/prime.worker.min.js'] = gzipBase64(fs.readFileSync(path.join(dir, 'assets', 'forge', 'prime.worker.min.js')));
    for (const f of fs.readdirSync(path.join(dir, 'assets', 'fonts')).sort()) {
        if (!/\.(fnt|png)$/.test(f)) continue;
        files[`assets/fonts/${f}`] = gzipBase64(fs.readFileSync(path.join(dir, 'assets', 'fonts', f)));
    }

    // ---- index.html ----
    let html = rd('index.html');
    html = patchOnce(html, '<script src="toolbox-theme.js"></script>',
        `<script>\n${noCloseScript(rd('toolbox-theme.js'))}\n</script>`, 'inline toolbox-theme.js');
    html = html.replace(/<link rel="icon"[^>]*>/, '');
    let css = rd('assets/main.css');
    const cssUrls = css.match(/url\([^)]*\)/g) || [];
    for (const u of new Set(cssUrls)) {
        const ref = u.slice(4, -1).replace(/^["']|["']$/g, '');
        if (/^data:/.test(ref)) continue;
        const file = path.resolve(path.join(dir, 'assets'), ref);
        if (!/\.ttf$/i.test(file) || !fs.existsSync(file)) throw new Error(`CyberChef CSS: unexpected url(${ref})`);
        css = css.split(u).join(`url(${dataUrl(file, 'font/ttf')})`);
    }
    html = patchOnce(html, '<link href="assets/main.css" rel="stylesheet">',
        `<style>\n${noCloseStyle(css)}\n</style>`, 'inline main.css');
    html = patchOnce(html, '<script defer="defer" src="assets/main.js"></script>', '', 'remove main.js tag');
    for (const img of ['cook_male-32x32.png', 'cyberchef-128x128.png', 'fork_me.png']) {
        html = patchOnce(html, `src="images/${img}"`, `src="${dataUrl(path.join(dir, 'images', img), 'image/png')}"`, img);
    }

    // The toolbox theme (light/dark) becomes CyberChef's theme (classic/dark). The shell
    // replaces __CRYPTOTOOLBOX_THEME__ when it opens the page.
    const themeScript = '<script>(function(){var t="__CRYPTOTOOLBOX_THEME__";' +
        'window.__ccTheme=t==="light"?"classic":"dark";' +
        'try{document.documentElement.className=window.__ccTheme;}catch(e){}})();</script>';
    html = patchOnce(html, '</head>', `${themeScript}\n</head>`, 'theme script');

    const payload = JSON.stringify({ main: gzipBase64(Buffer.from(main, 'utf8')), files });
    html = patchOnce(html, '</body>',
        `<script type="application/json" id="cc-payload">${payload}</script>\n` +
        `<script>\n${BOOT}\n</script>\n</body>`, 'payload and boot script');

    if (/(?:src|href)="(?:assets|images|modules)\//.test(html)) {
        throw new Error('CyberChef page still references a local file');
    }
    return { html, modules: included.length, omitted: [...OMIT_MODULES] };
}

module.exports = { buildCyberChefPage };
