The terminal is the page. While it works, nothing else is on the screen.

**Examples**
- A full-screen terminal with no tab bar, such as Ghostty: text from edge to edge, and no frame.
- The browser's own "press Esc to exit full screen" notice: one plain line near the top that goes away by itself.

**Messages**
- One at a time, centered near the top, over the terminal and never in it.
- One or two short sentences: what happened, or what to do now. Errors name the cause.
- Shown only while they're true. They go the moment the key is touched or the shell opens.
- A button only when there's something to do, and then only one. It has the focus, so Enter works.

**States**
- Loading: a black page. No spinner or logo.
- Broken: the last screen stays readable behind the message.
- A small window: the message fits its width, and the terminal keeps every cell it can.

**Color and type**
- Black behind everything. The program in the terminal owns every other color.
- The terminal uses the deployment's font, and messages use the system's.
- The colors, sizes and fonts are in `web/style.css`.

**Avoid:** toolbars, menus, settings, branding, animation, sound, stacked messages, and anything that moves the terminal's text.
