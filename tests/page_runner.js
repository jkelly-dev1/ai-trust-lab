// Runs the page's script against a fake document and prints what a snippet
// evaluates to. Input on stdin: {"app": path, "html": path, "snippet": js,
// "replies": [...]}. Each reply is {"status": n, "type": content-type or null,
// "body": object} and answers one fetch in order; {"fail": message} makes that
// fetch reject, and {"unreadable": message} makes its json() reject. The
// requests made, with their method and headers, are kept in __requests.
// The document holds exactly the elements index.html declares with an id, each
// starting with that tag's hidden, value, checked, type, role, aria-selected,
// aria-disabled and tabindex; getElementById answers null for any other id, and querySelector for a
// selector index.html has no element for, as a browser does.
'use strict';
const fs = require('fs');
const vm = require('vm');

function Element(tag, doc) {
  this.tagName = String(tag).toUpperCase();
  this.children = [];
  this.attrs = {};
  this.handlers = {};
  this.value = '';
  this.checked = false;
  this.hidden = false;
  this.disabled = false;
  this.className = '';
  this.selectedIndex = 0;
  this._doc = doc;
}
// A text node: a child like any other, so clear() can remove it.
function Text(value) { this.data = String(value); }
Object.defineProperty(Text.prototype, 'textContent', {
  get() { return this.data; }, set(v) { this.data = String(v); }
});
Object.defineProperty(Element.prototype, 'firstChild', {
  get() { return this.children[0] || null; }
});
Object.defineProperty(Element.prototype, 'textContent', {
  get() { return this.children.map(c => c.textContent).join(''); },
  set(v) { this.children = v === '' ? [] : [new Text(v)]; }
});
Element.prototype.appendChild = function (c) { this.children.push(c); c.parent = this; return c; };
Element.prototype.removeChild = function (c) { this.children = this.children.filter(x => x !== c); return c; };
Element.prototype.addEventListener = function (ev, fn) { (this.handlers[ev] = this.handlers[ev] || []).push(fn); };
Element.prototype.setAttribute = function (k, v) { this.attrs[k] = String(v); };
Element.prototype.focus = function () { this.attrs.focused = 'yes'; };
Element.prototype.all = function () { return [this].concat(...this.children.map(c => c.all ? c.all() : [])); };

// Each element index.html declares with an id: its tag and its attributes.
function declared(html) {
  const out = {};
  const tag = /<([a-zA-Z][\w-]*)\b([^>]*?)\bid="([^"]+)"([^>]*)>/g;
  let m;
  while ((m = tag.exec(html)) !== null) {
    const attrs = {};
    const text = m[2] + ' ' + m[4];
    const attr = /([\w-]+)(?:="([^"]*)")?/g;
    let a;
    while ((a = attr.exec(text)) !== null) { attrs[a[1]] = a[2] === undefined ? '' : a[2]; }
    let inner = '';
    if (m[1] === 'textarea' || m[1] === 'label') {
      const close = html.indexOf('</' + m[1] + '>', tag.lastIndex);
      inner = html.slice(tag.lastIndex, close).replace(/<[^>]*>[\s\S]*$/, '').replace(/&amp;/g, '&');
    }
    out[m[3]] = { tag: m[1], attrs: attrs, inner: inner };
  }
  return out;
}

// The tag of the first element of index.html the selector names, or null.
function firstMatch(html, sel) {
  const markup = html.replace(/<!--[\s\S]*?-->/g, '');
  const cls = sel.match(/^\.([\w-]+)$/);
  if (cls) {
    for (const m of markup.matchAll(/<([a-zA-Z][\w-]*)\b[^>]*?\sclass="([^"]*)"/g)) {
      if (m[2].split(/\s+/).includes(cls[1])) { return m[1]; }
    }
    return null;
  }
  const inside = sel.match(/^#([\w-]+) (\w+)$/);
  if (!inside) { throw new Error('the fake document cannot read the selector ' + sel); }
  const open = markup.match(new RegExp('<([a-zA-Z][\\w-]*)\\b[^>]*?\\sid="' + inside[1] + '"[^>]*>'));
  if (!open) { return null; }
  const from = open.index + open[0].length;
  const body = markup.slice(from, markup.indexOf('</' + open[1] + '>', from));
  return new RegExp('<' + inside[2] + '\\b').test(body) ? inside[2] : null;
}

function makeDocument(html) {
  const bySelector = {};
  const byId = {};
  const known = declared(html);
  const doc = {
    createElement(tag) { return new Element(tag, doc); },
    getElementById(id) {
      if (!byId[id]) {
        const d = known[id];
        if (!d) { return null; }
        const e = new Element(d.tag, doc);
        const a = d.attrs;
        e.hidden = 'hidden' in a;
        e.checked = 'checked' in a;
        if ('type' in a) { e.type = a.type; }
        if ('value' in a) { e.value = a.value; }
        if (d.tag === 'textarea') { e.value = d.inner; }
        for (const k of ['role', 'aria-selected', 'tabindex', 'for', 'aria-disabled']) {
          if (k in a) { e.attrs[k] = a[k]; }
        }
        if (d.tag === 'label' && d.inner.trim()) { e.children = [new Text(d.inner)]; }
        byId[id] = e;
      }
      return byId[id];
    },
    // Only `#id tag[type=value]` parts, comma-separated: the shape the page uses.
    querySelectorAll(sel) {
      const out = [];
      for (const part of sel.split(',')) {
        const m = part.trim().match(/^#([\w-]+) (\w+)\[type=(\w+)\]$/);
        if (!m) { throw new Error('the fake document cannot read the selector ' + part); }
        doc.getElementById(m[1]).all().forEach(e => {
          if (e.tagName === m[2].toUpperCase() && e.type === m[3]) { out.push(e); }
        });
      }
      return out;
    },
    // Only `.class` and `#id tag`: the shapes the page uses.
    querySelector(sel) {
      if (!(sel in bySelector)) {
        const tag = firstMatch(html, sel);
        bySelector[sel] = tag ? new Element(tag, doc) : null;
      }
      return bySelector[sel];
    }
  };
  return doc;
}

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const doc = makeDocument(fs.readFileSync(input.html, 'utf8'));
const replies = input.replies.slice();
const requests = [];
function fetch(url, opts) {
  requests.push({ url: url, body: opts && opts.body ? JSON.parse(opts.body) : null,
                  method: opts && opts.method ? opts.method : 'GET',
                  headers: opts && opts.headers ? opts.headers : {} });
  const r = replies.shift() || { status: 200, type: 'application/json', body: { payloads: [] } };
  if (r.fail) { return Promise.reject(new Error(r.fail)); }
  return Promise.resolve({
    status: r.status,
    headers: { get(k) { return k.toLowerCase() === 'content-type' && r.type !== undefined ? r.type : null; } },
    json() { return r.unreadable ? Promise.reject(new Error(r.unreadable)) : Promise.resolve(r.body); }
  });
}
const context = vm.createContext({ document: doc, fetch: fetch, console: console, __requests: requests,
                                   setTimeout: setTimeout });
vm.runInContext(fs.readFileSync(input.app, 'utf8'), context, { filename: 'app.js' });
setTimeout(function () {
  Promise.resolve(vm.runInContext('(function(){' + input.snippet + '})()', context))
    .then(function (v) { process.stdout.write(JSON.stringify(v === undefined ? null : v)); },
          function (e) { process.stdout.write(JSON.stringify({ error: String(e) })); });
}, 0);
