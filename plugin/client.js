window.__ModuleLoader__.load({
  id: "@kihara777/dsh-ajar-plugin",
  factory: (require) => {
    var module = { exports: {} };
    var exports = module.exports;
    Object.defineProperty(exports, Symbol.toStringTag, { value: "Module" });

    /**
     * ajar —— 浏览器端那个按钮。
     *
     * ## 样式照 `dsh-webauthn-host` 的条目
     *
     * 那是同位置上唯一能看的范例：官方的 `sidebar.footer.action` 槽**管外围布局**，
     * 条目只该管自己 —— 36x36 图标态 / 42px 宽态、圆角与前景色全用宿主变量。
     * **不写死颜色**，主题切换时跟着走。
     *
     * ## 它打开的是 dsh 自己的路由，不是 127.0.0.1:8610
     *
     * 面板由 Host 侧代理（`/api/ajar/panel`）。直接开 `127.0.0.1:8610` 在本机也能用，
     * 但**远程访问时那个地址是浏览器那台机器的**，不是服务器的 —— 所以统一走代理。
     */
    const React = require("react");

    const STYLE_ID = "dsh-ajar-entry-style";
    const CSS = [
      ".dshAjarEntry{box-sizing:border-box;flex:none;width:36px;min-width:36px;display:block;margin:4px 2px}",
      ".dshAjarEntry button{box-sizing:border-box;width:36px;height:36px;min-height:36px;",
      "display:inline-flex;align-items:center;justify-content:center;padding:0;border:none;",
      "background:transparent;color:var(--dsw-alias-label-secondary);cursor:pointer;",
      "border-radius:var(--dsw-radius-md,12px)}",
      ".dshAjarEntry button:hover{background:var(--dsw-alias-interactive-bg-hover);",
      "color:var(--dsw-alias-label-primary)}",
      ".dshAjarEntry.isWide{flex:0 1 auto;width:fit-content;min-width:36px;max-width:100%;height:42px}",
      ".dshAjarEntry.isWide button{width:auto;max-width:100%;height:42px;justify-content:flex-start;",
      "gap:var(--dsh-sidebar-label-gap,6px);",
      "padding:0 calc(var(--dsh-sidebar-row-padding,12px) - var(--dsh-sidebar-paint-inset,3px));",
      "font:inherit;font-size:var(--dsh-sidebar-label-size,13px)}",
      ".dshAjarEntry svg{width:18px;height:18px;flex:none}",
    ].join("");

    function ensureStyle() {
      if (document.getElementById(STYLE_ID) !== null) return;
      const el = document.createElement("style");
      el.id = STYLE_ID;
      el.textContent = CSS;
      document.head.appendChild(el);
    }

    /** 一扇虚掩的门。 */
    function DoorIcon() {
      return React.createElement(
        "svg",
        {
          viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.8,
          strokeLinecap: "round", strokeLinejoin: "round", "aria-hidden": true,
        },
        [
          React.createElement("path", { key: "d", d: "M5 21V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v17" }),
          React.createElement("path", { key: "f", d: "M3 21h18" }),
          React.createElement("circle", { key: "h", cx: 14, cy: 12, r: 1 }),
        ],
      );
    }

    function AjarEntry(props) {
      ensureStyle();
      const wide = props?.wide === true;
      // **新窗口**：面板是整页（里面有不可逆动作，浮层容易误关）。
      const open = () => globalThis.open?.("/api/ajar/panel", "_blank", "noopener");
      return React.createElement(
        "div",
        { className: "dshAjarEntry" + (wide ? " isWide" : "") },
        React.createElement(
          "button",
          { type: "button", title: "远程访问", "aria-label": "远程访问", onClick: open },
          React.createElement(DoorIcon, null),
          wide ? React.createElement("span", null, "远程访问") : null,
        ),
      );
    }

    function apply(ctx) {
      ctx.slots.inject("sidebar.footer.action", () =>
        ctx.slots.register(
          { name: "sidebar.footer.action", id: "ajar", order: 610 },
          AjarEntry,
        ),
      );
    }

    exports.AjarEntry = AjarEntry;
    exports.apply = apply;
    exports.inject = ["slots"];
    return module.exports;
  },
});
