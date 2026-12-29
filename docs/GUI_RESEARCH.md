# Researcher workspace

At 1024 pixels wide, the previous layout reserved both sides of the window and left roughly 380 pixels for code. The revised layout gives code about 700 pixels while keeping the function list visible. Selecting **Context** trades the list for details when only one panel fits.

[Before](gui-research/before.png) · [After](gui-research/after.png) · [Large text](gui-research/workspace-1281.png) · [Text reader](gui-research/reader.png)

## What researchers reported

These are individual experiences across different tool versions. They suggest design priorities but cannot establish a performance ranking or how often users encounter a problem.

| Tool | What worked | What got in the way | ReverseMe design choice |
|---|---|---|---|
| IDA | [Users described responsive navigation and efficient manual exploration](https://news.ycombinator.com/item?id=47035968). | The same discussion describes a steep learning curve and the cost of switching familiar controls. | Keep back and forward visible, display keyboard hints and let people find actions by name. |
| Ghidra | [Sijin Joseph found that naming and typing made the decompiler output easy to read](https://sijinjoseph.com/post/2019-03-12-ghidra-first-impressions/). | His 2019 account describes a dense interface and habits learned in IDA that got in the way. [Other users reported perceived lag](https://news.ycombinator.com/item?id=47035968). | Reserve the largest pane for reading. Group secondary options and let researchers temporarily hide surrounding panels. |
| Binary Ninja | [Researchers valued browsing large collections of functions and types and switching representations](https://news.ycombinator.com/item?id=47036348). | [A focus report](https://github.com/Vector35/binaryninja-api/issues/7219) describes a search shortcut opening global search when the user expected a local filter. | Put representations together. Give the function filter and global search separate shortcuts. |

## Checks and limits

The [GUI guide](release/GUI.md#layout) covers the controls. The screenshots use the same synthetic two-function example. Recreate previews from the gui directory with `RM_LAYOUT_SHOTS=/tmp/reverseme-previews cargo test --lib workspace_previews -- --ignored`.

Tests exercise keyboard access to a hidden browser, command search and text reading. They check that AccessKit receives the reader text. The reader takes a snapshot, so reopen it after changing the function. It does not describe graph geometry. Screen reader announcements and usability on large real projects still need direct evaluation.
