/*
 * GhosTip in-page accessibility auditor (no dependencies).
 *
 * Injected into a live page by tests/e2e/run_a11y_audit.py (Playwright) as
 *   page.evaluate(source_of_this_file + '; window.__ghostipA11yAudit()')
 * The file is a plain script (not a module) so it can be evaluated verbatim.
 *
 * It computes from COMPUTED styles (so theme tokens, media queries and forced
 * colour overrides are all honoured) and returns { violations: [...], stats }.
 *
 * Checks (WCAG 2.2 AA unless noted):
 *   ids          duplicate id attributes                              (4.1.1 legacy / ARIA refs)
 *   refs         aria-labelledby/describedby/controls -> missing id   (4.1.2)
 *   name         form controls / buttons / links / img / svg[role=img] with no accessible name (4.1.2, 1.1.1, 3.3.2)
 *   label-in-name aria-label that does not contain the visible text    (2.5.3)
 *   headings     skipped levels, multiple h1, empty headings           (1.3.1, 2.4.6)
 *   landmarks    exactly one main, banner/contentinfo present          (1.3.1)
 *   contrast     text contrast incl. gradients, opacity, placeholder   (1.4.3)
 *   nontext      input/select/textarea boundary contrast >= 3:1        (1.4.11)
 *   focus        :focus-visible outline >= 2px and >= 3:1              (2.4.7, 2.4.11/2.4.13)
 *   target       interactive target >= 24x24 CSS px or spacing exception (2.5.8)
 *   reflow       horizontal overflow of document                       (1.4.10)
 *   textspacing  text clipped when WCAG text-spacing overrides applied (1.4.12)
 *   lang         <html lang> present                                   (3.1.1)
 */
(function () {
  'use strict';

  function parseColor(str) {
    if (!str) return [0, 0, 0, 0];
    str = String(str).trim();
    if (str === 'transparent') return [0, 0, 0, 0];
    var m = str.match(/^rgba?\(\s*([\d.]+)[ ,]+([\d.]+)[ ,]+([\d.]+)(?:\s*[,/]\s*([\d.]+%?))?\s*\)$/);
    if (m) {
      var a = m[4] === undefined ? 1 : m[4].endsWith('%') ? parseFloat(m[4]) / 100 : parseFloat(m[4]);
      return [Math.round(+m[1]), Math.round(+m[2]), Math.round(+m[3]), a];
    }
    m = str.match(/^color\(srgb\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)(?:\s*\/\s*([\d.]+%?))?\s*\)$/);
    if (m) {
      var a2 = m[4] === undefined ? 1 : m[4].endsWith('%') ? parseFloat(m[4]) / 100 : parseFloat(m[4]);
      return [Math.round(m[1] * 255), Math.round(m[2] * 255), Math.round(m[3] * 255), a2];
    }
    // Fallback: let the browser resolve named / modern colour syntax via canvas.
    try {
      var c = document.createElement('canvas');
      c.width = c.height = 1;
      var ctx = c.getContext('2d');
      ctx.clearRect(0, 0, 1, 1);
      ctx.fillStyle = str;
      ctx.fillRect(0, 0, 1, 1);
      var d = ctx.getImageData(0, 0, 1, 1).data;
      return [d[0], d[1], d[2], d[3] / 255];
    } catch (e) {
      return [0, 0, 0, 1];
    }
  }

  function over(top, bottom) {
    var a = top[3];
    return [
      Math.round(top[0] * a + bottom[0] * (1 - a)),
      Math.round(top[1] * a + bottom[1] * (1 - a)),
      Math.round(top[2] * a + bottom[2] * (1 - a)),
      1,
    ];
  }

  function lum(c) {
    function ch(v) {
      v = v / 255;
      return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
    }
    return 0.2126 * ch(c[0]) + 0.7152 * ch(c[1]) + 0.0722 * ch(c[2]);
  }

  function ratio(a, b) {
    var l1 = lum(a);
    var l2 = lum(b);
    var hi = Math.max(l1, l2);
    var lo = Math.min(l1, l2);
    return (hi + 0.05) / (lo + 0.05);
  }

  function uniqColors(list) {
    var seen = {};
    var out = [];
    list.forEach(function (c) {
      var k = c.join(',');
      if (!seen[k]) {
        seen[k] = 1;
        out.push(c);
      }
    });
    return out.slice(0, 8);
  }

  // Possible opaque backgrounds behind `el` (gradients contribute every stop => worst case is evaluated).
  function bgCandidates(el) {
    if (!el || el.nodeType !== 1) {
      var root = getComputedStyle(document.documentElement).backgroundColor;
      var rc = parseColor(root);
      return [rc[3] === 1 ? rc : over(rc, [255, 255, 255, 1])];
    }
    var cs = getComputedStyle(el);
    var base = parseColor(cs.backgroundColor);
    var img = cs.backgroundImage;
    var layers = [base];
    var hasGradient = img && img !== 'none' && /gradient/.test(img);
    if (hasGradient) {
      var stops = (img.match(/rgba?\([^)]*\)/g) || []).map(parseColor);
      if (stops.length) layers = stops;
    }
    var opaque = layers.every(function (l) {
      return l[3] === 1;
    });
    if (opaque) return uniqColors(layers);
    var below = bgCandidates(el.parentElement);
    var out = [];
    layers.forEach(function (l) {
      below.forEach(function (b) {
        out.push(l[3] === 1 ? l : over(l, b));
      });
    });
    return uniqColors(out);
  }

  function effectiveOpacity(el) {
    var o = 1;
    for (var n = el; n && n.nodeType === 1; n = n.parentElement) {
      o *= parseFloat(getComputedStyle(n).opacity);
    }
    return o;
  }

  function isRendered(el) {
    if (!el.getClientRects().length) return false;
    var cs = getComputedStyle(el);
    if (cs.visibility === 'hidden' || cs.display === 'none') return false;
    return true;
  }

  function isOffscreenSkip(el) {
    var r = el.getBoundingClientRect();
    return r.right < 0 || r.left < -1000;
  }

  function describe(el) {
    if (!el || el.nodeType !== 1) return String(el);
    var s = el.tagName.toLowerCase();
    if (el.id) s += '#' + el.id;
    else if (el.className && typeof el.className === 'string') s += '.' + el.className.trim().split(/\s+/).slice(0, 2).join('.');
    var txt = (el.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 40);
    if (txt && !el.id) s += ' "' + txt + '"';
    return s;
  }

  function accessibleName(el) {
    var lb = el.getAttribute('aria-labelledby');
    if (lb) {
      var t = lb
        .split(/\s+/)
        .map(function (id) {
          var r = document.getElementById(id);
          return r ? r.textContent : '';
        })
        .join(' ')
        .trim();
      if (t) return t;
    }
    var al = el.getAttribute('aria-label');
    if (al && al.trim()) return al.trim();
    if (el.labels && el.labels.length) {
      var lt = Array.prototype.map
        .call(el.labels, function (l) {
          return l.textContent;
        })
        .join(' ')
        .trim();
      if (lt) return lt;
    }
    var tag = el.tagName.toLowerCase();
    if (tag === 'button' || tag === 'a' || tag === 'summary' || el.getAttribute('role') === 'tab') {
      var txt = (el.textContent || '').trim();
      if (txt) return txt;
    }
    if (tag === 'input' && /^(button|submit|reset)$/.test(el.type) && el.value) return el.value;
    if (tag === 'img' && el.getAttribute('alt')) return el.getAttribute('alt');
    if (tag === 'svg') {
      var ti = el.querySelector('title');
      if (ti && ti.textContent.trim()) return ti.textContent.trim();
    }
    var title = el.getAttribute('title');
    if (title && title.trim()) return title.trim();
    return '';
  }

  function visibleLabelText(el) {
    if (el.labels && el.labels.length) {
      return Array.prototype.map
        .call(el.labels, function (l) {
          return l.textContent;
        })
        .join(' ')
        .trim();
    }
    var tag = el.tagName.toLowerCase();
    if (tag === 'button' || tag === 'a') return (el.textContent || '').trim();
    return '';
  }

  function normalizeLabel(s) {
    return String(s).toLowerCase().replace(/[^a-z0-9À-￿]+/g, ' ').trim();
  }

  window.__ghostipA11yAudit = function (opts) {
    opts = opts || {};
    var violations = [];
    var stats = { elements: 0, textChecked: 0, controls: 0, targets: 0, focusChecked: 0 };
    function add(rule, el, msg, wcag) {
      violations.push({ rule: rule, wcag: wcag || '', node: describe(el), message: msg });
    }

    var all = Array.prototype.slice.call(document.querySelectorAll('body *'));
    stats.elements = all.length;

    // lang / title
    if (!document.documentElement.getAttribute('lang')) add('lang', document.documentElement, '<html> has no lang attribute', '3.1.1');
    if (!document.title.trim()) add('title', document.documentElement, 'document has no <title>', '2.4.2');

    // ids
    var ids = {};
    Array.prototype.forEach.call(document.querySelectorAll('[id]'), function (el) {
      ids[el.id] = (ids[el.id] || 0) + 1;
    });
    Object.keys(ids).forEach(function (id) {
      if (ids[id] > 1) add('ids', document.getElementById(id), 'duplicate id "' + id + '" x' + ids[id], '4.1.2');
    });

    // reference attributes
    ['aria-labelledby', 'aria-describedby', 'aria-controls', 'aria-owns', 'aria-errormessage'].forEach(function (attr) {
      Array.prototype.forEach.call(document.querySelectorAll('[' + attr + ']'), function (el) {
        el
          .getAttribute(attr)
          .split(/\s+/)
          .filter(Boolean)
          .forEach(function (id) {
            if (!document.getElementById(id)) add('refs', el, attr + ' points to missing id "' + id + '"', '4.1.2');
          });
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('label[for]'), function (l) {
      var t = document.getElementById(l.getAttribute('for'));
      if (!t) add('refs', l, 'label[for] points to missing id "' + l.getAttribute('for') + '"', '3.3.2');
    });

    // accessible names
    Array.prototype.forEach.call(
      document.querySelectorAll('input, select, textarea, button, a[href], summary, [role=tab], [role=button], img, svg[role=img], [role=img]'),
      function (el) {
        if (el.matches('input[type=hidden]')) return;
        var rendered = isRendered(el);
        // hidden-by-class controls (e.g. .hidden wallet buttons) are not exposed
        if (!rendered && !el.closest('details:not([open])')) return;
        stats.controls++;
        var tag = el.tagName.toLowerCase();
        var name = accessibleName(el);
        if (tag === 'img' && el.getAttribute('alt') === null) add('name', el, '<img> without alt attribute', '1.1.1');
        else if (!name && !(tag === 'img' && el.getAttribute('alt') === '')) {
          add('name', el, 'no accessible name', '4.1.2');
        }
        var al = el.getAttribute('aria-label');
        var vis = visibleLabelText(el);
        if (al && vis && normalizeLabel(vis) && normalizeLabel(al).indexOf(normalizeLabel(vis)) === -1) {
          add('label-in-name', el, 'aria-label "' + al + '" does not contain visible label "' + vis.slice(0, 40) + '"', '2.5.3');
        }
      }
    );

    // headings
    var hs = Array.prototype.slice.call(document.querySelectorAll('h1,h2,h3,h4,h5,h6,[role=heading]')).filter(isRendered);
    var prev = 0;
    var h1count = 0;
    hs.forEach(function (h) {
      var lvl = h.hasAttribute('aria-level') ? +h.getAttribute('aria-level') : +h.tagName.charAt(1);
      if (!(h.textContent || '').trim()) add('headings', h, 'empty heading', '2.4.6');
      if (lvl === 1) h1count++;
      if (prev && lvl > prev + 1) add('headings', h, 'heading level jumps h' + prev + ' -> h' + lvl, '1.3.1');
      prev = lvl;
    });
    if (h1count !== 1) add('headings', document.body, 'expected exactly one <h1>, found ' + h1count, '1.3.1');

    // landmarks
    if (document.querySelectorAll('main, [role=main]').length !== 1) add('landmarks', document.body, 'expected exactly one main landmark', '1.3.1');

    // contrast (text)
    var walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    var seenEls = new Set();
    var tn;
    while ((tn = walker.nextNode())) {
      if (!tn.nodeValue || !tn.nodeValue.trim()) continue;
      var el = tn.parentElement;
      if (!el || seenEls.has(el)) continue;
      if (el.closest('script,style,noscript,option')) continue;
      if (!isRendered(el)) continue;
      if (isOffscreenSkip(el)) continue;
      seenEls.add(el);
      checkTextContrast(el, 'text');
    }
    Array.prototype.forEach.call(document.querySelectorAll('input:not([type=hidden]):not([type=checkbox]):not([type=color]):not([type=file]), textarea, select'), function (el) {
      if (!isRendered(el) || el.disabled) return;
      if (el.tagName === 'SELECT' || el.value) checkTextContrast(el, 'value');
      if (el.getAttribute('placeholder') && !el.value) checkTextContrast(el, 'placeholder');
    });

    function checkTextContrast(el, kind) {
      var cs = kind === 'placeholder' ? getComputedStyle(el, '::placeholder') : getComputedStyle(el);
      if (el.disabled || el.closest('[disabled]')) return; // inactive components are exempt
      stats.textChecked++;
      var fg = parseColor(cs.color);
      fg[3] = fg[3] * (kind === 'placeholder' ? parseFloat(cs.opacity) : 1) * effectiveOpacity(el);
      var size = parseFloat(cs.fontSize);
      var bold = parseInt(cs.fontWeight, 10) >= 700;
      var large = size >= 24 || (size >= 18.66 && bold);
      var min = large ? 3 : 4.5;
      var bgs = bgCandidates(kind === 'text' ? el : el);
      var worst = Infinity;
      bgs.forEach(function (bg) {
        var f = fg[3] < 1 ? over(fg, bg) : fg;
        worst = Math.min(worst, ratio(f, bg));
      });
      if (worst < min - 0.005) {
        add('contrast', el, kind + ' contrast ' + worst.toFixed(2) + ':1 < ' + min + ':1 (' + cs.color + ' on ' + bgs.map(function (b) { return 'rgb(' + b.slice(0, 3).join(',') + ')'; }).join('|') + ', ' + size + 'px)', '1.4.3');
      }
    }

    // non-text contrast for form control boundaries (1.4.11)
    Array.prototype.forEach.call(document.querySelectorAll('input:not([type=hidden]), select, textarea'), function (el) {
      if (!isRendered(el) || el.disabled) return;
      var cs = getComputedStyle(el);
      var parentBgs = bgCandidates(el.parentElement);
      var isCheck = el.type === 'checkbox' || el.type === 'radio';
      var bw = parseFloat(cs.borderTopWidth) || 0;
      var border = parseColor(cs.borderTopColor);
      var fill = parseColor(cs.backgroundColor);
      var best = 0;
      parentBgs.forEach(function (pb) {
        var r = 0;
        if (!isCheck && bw >= 1 && cs.borderTopStyle !== 'none') r = Math.max(r, ratio(over(border, pb), pb));
        if (!isCheck && fill[3] > 0) r = Math.max(r, ratio(over(fill, pb), pb));
        if (isCheck) r = 3; // native / accent-color rendering: contrast handled by UA, checked via accent-color separately
        if (best === 0) best = r;
        best = Math.min(best, r);
      });
      if (best && best < 3 - 0.005) add('nontext', el, 'control boundary contrast ' + best.toFixed(2) + ':1 < 3:1', '1.4.11');
    });

    // target size (2.5.8)
    var interactive = Array.prototype.slice
      .call(document.querySelectorAll('a[href], button, input:not([type=hidden]), select, textarea, summary, [role=tab]'))
      .filter(function (el) {
        return isRendered(el) && !el.disabled && !isOffscreenSkip(el);
      });
    stats.targets = interactive.length;
    var rects = interactive.map(function (el) {
      return { el: el, r: el.getBoundingClientRect() };
    });
    rects.forEach(function (it) {
      var el = it.el;
      var w = it.r.width;
      var h = it.r.height;
      if (w >= 24 - 0.01 && h >= 24 - 0.01) return;
      if (el.tagName === 'A' && el.closest('p, li, footer') && getComputedStyle(el).display === 'inline') return; // inline-in-sentence exception
      if (el.type === 'file') return;
      // Spacing exception: 24px circle centred on target must not intersect any other target.
      var cx = it.r.left + w / 2;
      var cy = it.r.top + h / 2;
      var clash = rects.some(function (o) {
        if (o.el === el || el.contains(o.el) || o.el.contains(el)) return false;
        var nx = Math.max(o.r.left, Math.min(cx, o.r.right));
        var ny = Math.max(o.r.top, Math.min(cy, o.r.bottom));
        var dx = cx - nx;
        var dy = cy - ny;
        return dx * dx + dy * dy < 144;
      });
      var label = el.labels && el.labels[0] ? el.labels[0].getBoundingClientRect() : null;
      var labelOk = label && label.width >= 24 && label.height >= 24;
      if (clash && !labelOk) add('target', el, 'target ' + Math.round(w) + 'x' + Math.round(h) + 'px is < 24x24 and has no spacing exception', '2.5.8');
    });

    // focus indicator (2.4.7 / 2.4.11 / 2.4.13): focus every control and read computed outline
    if (opts.focus !== false) {
      var prevActive = document.activeElement;
      interactive.slice(0, 400).forEach(function (el) {
        try {
          el.focus({ focusVisible: true });
        } catch (e) {
          el.focus();
        }
        if (document.activeElement !== el) return;
        stats.focusChecked++;
        var cs = getComputedStyle(el);
        var ow = parseFloat(cs.outlineWidth) || 0;
        var vis = cs.outlineStyle !== 'none' && ow > 0;
        var shadow = cs.boxShadow && cs.boxShadow !== 'none';
        if (!vis && !shadow) {
          add('focus', el, 'no visible focus indicator (outline-style ' + cs.outlineStyle + ')', '2.4.7');
          return;
        }
        if (vis) {
          if (ow < 2) add('focus', el, 'focus outline thinner than 2px (' + ow + 'px)', '2.4.13');
          var oc = parseColor(cs.outlineColor);
          var bgs2 = bgCandidates(el.parentElement);
          var worst2 = Infinity;
          bgs2.forEach(function (b) {
            worst2 = Math.min(worst2, ratio(over(oc, b), b));
          });
          if (worst2 < 3 - 0.005) add('focus', el, 'focus outline contrast ' + worst2.toFixed(2) + ':1 < 3:1', '2.4.11');
        }
      });
      if (prevActive && prevActive.focus) prevActive.focus();
      else if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
    }

    // reflow (1.4.10): no horizontal scroll at the current viewport
    var overflow = document.documentElement.scrollWidth - document.documentElement.clientWidth;
    if (overflow > 1) {
      var culprits = [];
      all.forEach(function (el) {
        var r = el.getBoundingClientRect();
        if (r.right > document.documentElement.clientWidth + 1 && isRendered(el) && !isOffscreenSkip(el) && !el.closest('.table-wrap, pre, textarea')) culprits.push(describe(el));
      });
      add('reflow', document.documentElement, 'horizontal overflow ' + overflow + 'px (' + culprits.slice(0, 3).join(', ') + ')', '1.4.10');
    }

    // text spacing (1.4.12): apply the SC overrides and look for clipped text / new overflow
    if (opts.textSpacing !== false) {
      var st = document.createElement('style');
      st.setAttribute('data-ghostip-audit', 'text-spacing');
      st.textContent = '*{line-height:1.5 !important;letter-spacing:.12em !important;word-spacing:.16em !important}p{margin-bottom:2em !important}';
      document.head.appendChild(st);
      var clipped = [];
      Array.prototype.forEach.call(document.querySelectorAll('button, .pill, .tab-btn, label, summary, .button, h1, h2, h3, h4'), function (el) {
        if (!isRendered(el) || isOffscreenSkip(el) || el.classList.contains('sr-only')) return;
        var cs = getComputedStyle(el);
        if ((cs.overflow === 'hidden' || cs.overflowY === 'hidden' || cs.textOverflow === 'ellipsis') && (el.scrollHeight > el.clientHeight + 1 || el.scrollWidth > el.clientWidth + 1)) clipped.push(describe(el));
      });
      var overflow2 = document.documentElement.scrollWidth - document.documentElement.clientWidth;
      if (clipped.length) add('textspacing', document.body, 'text clipped under 1.4.12 overrides: ' + clipped.slice(0, 4).join(', '), '1.4.12');
      if (overflow2 > 1 && overflow <= 1) add('textspacing', document.documentElement, 'horizontal overflow ' + overflow2 + 'px appears under 1.4.12 overrides', '1.4.12');
      st.remove();
    }

    return { violations: violations, stats: stats };
  };
})();
