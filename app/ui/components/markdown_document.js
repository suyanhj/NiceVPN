export default {
  template: '<div></div>',
  props: { content: String },
  mounted() {
    this.renderMarkdown();
  },
  watch: {
    content() { this.renderMarkdown(); },
  },
  methods: {
    async renderMarkdown() {
      const source = this.content || "";
      const root = this.$el;
      try {
        await this.$nextTick();
        const { marked } = await import(
          (window.path_prefix || "") + "/static/vendor/marked-17.0.5.esm.js"
        );
        if (!root.isConnected || source !== this.content) return;
        // Use the same browser sanitizer as NiceGUI's ui.html and ui.markdown.
        // Never fall back to unsanitized innerHTML.
        root.setHTML(marked.parse(source, { gfm: true }));
        root.style.whiteSpace = "";
        root.querySelectorAll("pre > code").forEach(code => this.addCopyButton(code));
      } catch (error) {
        if (root.isConnected && source === this.content) {
          root.textContent = source;
          root.style.whiteSpace = "pre-wrap";
        }
        console.error("Markdown rendering failed", error);
      }
    },
    addCopyButton(code) {
      const pre = code.parentElement;
      const wrapper = document.createElement("div");
      wrapper.className = "vpn-markdown-code";
      pre.replaceWith(wrapper);
      const bar = document.createElement("div");
      bar.className = "vpn-markdown-code-bar";
      const label = document.createElement("span");
      label.textContent = Array.from(code.classList)
        .find(name => name.startsWith("language-"))?.slice(9) || "text";
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = "复制";
      button.addEventListener("click", async () => {
        const text = code.textContent.replace(/\n$/, "");
        let copied = false;
        try {
          if (window.isSecureContext && navigator.clipboard) {
            await navigator.clipboard.writeText(text);
            copied = true;
          }
        } catch {
          // Continue with the existing HTTP-compatible clipboard helper.
        }
        if (!copied) {
          try {
            copied = await window.vpnClipboard?.copy(text);
          } catch {
            copied = false;
          }
        }
        if (!copied) {
          const selection = window.getSelection();
          const range = document.createRange();
          range.selectNodeContents(code);
          selection?.removeAllRanges();
          selection?.addRange(range);
        }
        button.textContent = copied ? "已复制" : "已选中，请手动复制";
        window.setTimeout(() => { button.textContent = "复制"; }, 1800);
      });
      bar.append(label, button);
      wrapper.append(bar, pre);
    },
  },
};
