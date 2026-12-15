#!/usr/bin/env node
// Emulator challenge WAF "wsidchk" (GoDaddy/Newfold, halaman "One moment, please...").
// Pakai: node wsidchk-emulate.js < challenge.html  -> JSON {forms:[...], xhr:[...]}
// Form berisi action (/z0f76a1d14fd21a8fb5fd0d03e0fdc3d3cedae52f) + field wsidchk/pdata/id/ts/cttl.
const fs = require('fs');
const html = fs.readFileSync(0, 'utf8');
const scripts = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]);
if (!scripts.length) { console.error('NO_SCRIPT'); process.exit(2); }
const code = scripts[scripts.length - 1];
const captured = { forms: [], xhr: [] };
class El {
  constructor(tag) { this.tag = tag; this.children = []; }
  appendChild(c) { this.children.push(c); return c; }
  addEventListener() {}
  submit() { captured.forms.push(JSON.parse(JSON.stringify(this.toObj()))); }
  toObj() { const o = { tag: this.tag, props: {}, children: [] };
    for (const k of Object.keys(this)) { if (k === 'children' || k === 'tag') continue; o.props[k] = this[k]; }
    o.children = this.children.map(c => (c.toObj ? c.toObj() : c)); return o; }
}
class Form extends El { constructor() { super('form'); } }
const container = new El('div');
global.PluginArray = function () {}; global.MimeTypeArray = function () {};
global.Plugin = function () {}; global.MimeType = function () {};
const plugins = Object.create(PluginArray.prototype); plugins.length = 0;
const mimes = Object.create(MimeTypeArray.prototype); mimes.length = 0;
global.window = global;
global.document = {
  getElementById: () => container,
  createElement: (t) => (t === 'form' ? new Form() : new El(t)),
  addEventListener: (ev, fn) => { try { fn(); } catch (e) { console.error('DOM_ERR', e.message); } },
};
global.navigator = {
  userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36',
  appVersion: '5.0 (Windows)', languages: ['en-US', 'en'], plugins, mimeTypes: mimes,
};
global.outerHeight = 937; global.outerWidth = 1552;
global.addEventListener = () => {};
global.setTimeout = (fn) => { try { fn(); } catch (e) { console.error('TMR_ERR', e.message); } return 0; };
global.XMLHttpRequest = class { open(m, u) { this.method = m; this.url = u; } send() { captured.xhr.push({ method: this.method, url: this.url }); } };
try { eval(code); } catch (e) { console.error('EVAL_ERR', e.message); }
console.log(JSON.stringify(captured));
