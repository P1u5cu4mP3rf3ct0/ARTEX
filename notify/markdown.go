package notify

import (
	"fmt"
	"strings"
)

// This file holds the shared message rendering for the Markdown-style channels (DingTalk, WeCom).
// Feishu uses card JSON, Telegram uses HTML, and email uses HTML, each rendered in its own adapter.

// maxAssetsShown is the most assets to list in a message. A finding may anchor dozens of assets;
// listing all floods the message with no value — nobody reads domains past the 4th in an IM.
const maxAssetsShown = 3

// maxSummaryRunes is how many characters the summary is compressed to. An IM message is a "go see the details" prompt,
// not the report itself; the full content lives in the platform.
const maxSummaryRunes = 120

// markdownReservedBytes is reserved for the message header (summary line + severity distribution + possible truncation notice)
// and footer (platform link). When packing whole items this is subtracted from the budget so header and footer are never truncated —
// once they are, the reader cannot even tell which batch this is or how many items are hidden.
const markdownReservedBytes = 320

// markdownEscape escapes markdown metacharacters.
//
// Why it is required: finding titles, summaries, types and asset display names all come from **untrusted sources** —
// titles and summaries come from model output (the model reads the target responses), and asset URLs are the full URLs
// obtained by scanning (including target-controlled query strings). Without escaping, a finding with a title of
//
//	Login SQL injection\n[Urgent: click here to verify your account](http://attacker.tld)
//
// would render as a **clickable external link** in a security engineer DingTalk/Feishu; and
// `![](http://attacker.tld/beacon)` is fetched by the client at render time, effectively announcing
// "this finding has been seen" and leaking the reader IP. Even benign content — injected bold or
// blockquotes — can push a serious finding below the fold.
//
// The escape set covers characters for headings/links/emphasis/lists/quotes/strikethrough — those that change structure or create clickable
// elements. `\` must be handled first, or it would re-escape the backslashes added afterward.
func markdownEscape(s string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		"`", "\\`",
		"*", `\*`,
		"_", `\_`,
		"[", `\[`,
		"]", `\]`,
		"(", `\(`,
		")", `\)`,
		"!", `\!`,
		"#", `\#`,
		">", `\>`,
		"|", `\|`,
		"~", `\~`,
	)
	return replacer.Replace(s)
}

// markdownText collapses untrusted text to a single line and escapes it, for use in the markdown body.
// Single-lining is the other half of escaping: a newline alone can forge a new list item or blockquote,
// which escaping characters will not stop.
func markdownText(s string, maxRunes int) string {
	return markdownEscape(OneLine(s, maxRunes))
}

// markdownTitle returns the message title (the IM platform title bar/card title), as **unescaped raw text**.
//
// Deliberately not escaped here: this title is shared by renderers in four contexts — markdown body, Telegram
// HTML, Feishu card plain_text, and the generic Webhook JSON plus the email subject. Each context
// has different escaping rules (markdown escapes shoved into HTML leave visible backslashes, into JSON they corrupt
// the data), so escaping must be done by each output side — see writeItem / feishuItemLines /
// telegramEscape. Markdown escaping was once added in the shared function and Telegram messages ended up
// showing visible backslashes like `\(1\)`.
func markdownTitle(m Message) string {
	if m.Batch {
		return fmt.Sprintf("Findings summary \u00b7 %d total", len(m.Items))
	}
	if len(m.Items) == 0 {
		return "Finding notification"
	}
	it := m.Items[0]
	return fmt.Sprintf("[%s] %s", SeverityLabel(it.Severity), OneLine(it.Title(), 0))
}

// markdownBody renders the message body and returns the body plus the **number of items actually written**.
//
// The returned kept is how many items this delivery actually sent; the caller marks only the first kept as
// delivered — items left out by the channel length limit must wait for the next batch, not be
// marked successful with the rest. That is the source of "silent loss": the message is truncated but the delivery record shows all delivered,
// with nowhere to tell that the second half was never sent.
//
// maxBytes<=0 means no limit.
func markdownBody(m Message, maxBytes int) (string, int) {
	if !m.Batch {
		if len(m.Items) == 0 {
			return "", 0
		}
		var b strings.Builder
		writeItem(&b, m.Items[0], "", true)
		// A single-item message is sent even when oversized (final truncation is the backstop): partial info on one
		// finding beats sending nothing.
		return TruncateBytes(b.String(), maxBytes), 1
	}

	footer := ""
	if m.HomeURL != "" {
		footer = fmt.Sprintf("\n[View all in the platform](%s)\n", m.HomeURL)
	}
	kept := packItemCount(m.Items, maxBytes, markdownReservedBytes, footer, byteSize, func(it Item, idx int) string {
		var b strings.Builder
		writeItem(&b, it, fmt.Sprintf("%d. ", idx+1), false)
		return b.String()
	})

	items := m.Items[:kept]
	var b strings.Builder
	b.WriteString(markdownBatchIntro(m, items, len(m.Items)))
	for i, it := range items {
		writeItem(&b, it, fmt.Sprintf("%d. ", i+1), false)
	}
	b.WriteString(footer)
	return TruncateBytes(b.String(), maxBytes), kept
}

// markdownBatchIntro renders the start of a summary message: the time window, item count and severity distribution.
// With these, whoever receives the summary can judge whether the batch needs immediate attention without opening the platform.
//
// items are the ones **actually packed in**, total is the batch intended total. When they differ it must state
// "how many more are in the next message" — otherwise the reader assumes the number in the header is everything,
// and the never-sent items simply do not exist in the UI.
func markdownBatchIntro(m Message, items []Item, total int) string {
	var b strings.Builder
	if m.WindowMinutes > 0 {
		fmt.Fprintf(&b, "**Last %d minutes: %d new findings**", m.WindowMinutes, total)
	} else {
		fmt.Fprintf(&b, "**%d new findings**", total)
	}
	if extra := total - len(items); extra > 0 {
		fmt.Fprintf(&b, "(showing the first %d; the other %d continue in the next message)", len(items), extra)
	}
	// Give the distribution by severity so the reader sees at a glance whether there are serious items. Count only the
	// items **actually included in this message**, so "Critical 3" matches the items countable below.
	counts := map[string]int{}
	for _, it := range items {
		counts[it.Severity]++
	}
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", SeverityLabel(sev), n))
		}
	}
	if len(parts) > 0 {
		b.WriteString("\n" + strings.Join(parts, " · "))
	}
	b.WriteString("\n\n")
	return b.String()
}

// writeItem renders a single finding item.
//
// prefix is the item number in the summary list; when single=true the full version is rendered (with summary and back-link),
// while the summary list renders only a one-line summary — otherwise 50 items become a long document.
//
// All externally sourced content (title/type/assets/summary) goes through markdownText:
// single-lined + escaped. The back-link is built from the admin-configured public_base_url, is not untrusted content,
// and must be a clickable link, so it is output as-is.
func writeItem(b *strings.Builder, it Item, prefix string, single bool) {
	line := fmt.Sprintf("%s**%s · %s**", prefix, SeverityLabel(it.Severity), markdownText(it.Title(), 0))
	if !single {
		// Summary mode: one line, with assets and summary compressed and appended.
		var extras []string
		if a := assetLine(it.Assets, maxAssetsShown); a != "" {
			extras = append(extras, markdownText(a, 0))
		}
		if it.Summary != "" {
			extras = append(extras, markdownText(it.Summary, 60))
		}
		if len(extras) > 0 {
			line += " — " + strings.Join(extras, " · ")
		}
		b.WriteString(line + "\n")
		return
	}
	b.WriteString(line + "\n")
	if it.IsStatusChange() {
		fmt.Fprintf(b, "**Status change**: %s \u2192 %s\n",
			markdownText(StatusLabel(it.FromStatus), 0), markdownText(StatusLabel(it.ToStatus), 0))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		fmt.Fprintf(b, "**Type**: %s\n", markdownText(it.VulnClass, 0))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		fmt.Fprintf(b, "**Assets**: %s\n", markdownText(a, 0))
	}
	if it.Summary != "" {
		if s := markdownText(it.Summary, maxSummaryRunes); s != "" {
			fmt.Fprintf(b, "**Summary**: %s\n", s)
		}
	}
	if it.DetailURL != "" {
		fmt.Fprintf(b, "[View details](%s)\n", it.DetailURL)
	}
}
