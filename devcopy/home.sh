#!/bin/sh
# Fills the home of the development copy's user, with the same contents every
# time. Runs in that home, while the container's image is built.
set -eu

export GIT_AUTHOR_NAME=Dev GIT_AUTHOR_EMAIL=dev@example.com
export GIT_COMMITTER_NAME=Dev GIT_COMMITTER_EMAIL=dev@example.com

# A git repository with history.
git init --quiet --initial-branch=main notes
cd notes
commit() { # commit <day> <subject>
  git add --all
  GIT_AUTHOR_DATE="2026-01-$1T09:30:00Z" GIT_COMMITTER_DATE="2026-01-$1T09:30:00Z" git commit --quiet --message "$2"
}
printf '# Notes\n\nThings worth writing down.\n' >README.md
commit 05 "Start the notes"
day=6
for topic in backups cables coffee deploys fonts gardens keyboards latency monitors printers recipes shells; do
  printf '# %s\n\n- What works\n- What to try next\n' "$topic" >"$topic.md"
  commit "$(printf %02d "$day")" "Add a page on $topic"
  printf -- '- What to avoid, and why\n' >>"$topic.md"
  commit "$(printf %02d "$day")" "Say what to avoid about $topic"
  day=$((day + 1))
done
git checkout --quiet -b drafts
printf '# travel\n\n- Not finished\n' >travel.md
commit 20 "Draft a page on travel"
git checkout --quiet main
cd ..

# A long log.
awk 'BEGIN {
  split("INFO INFO INFO DEBUG DEBUG WARN ERROR", levels, " ")
  split("GET /|GET /assets/main.js|POST /api/login|GET /api/items?page=2|DELETE /api/items/17", requests, "|")
  for (i = 0; i < 20000; i++) {
    printf "2026-01-05T%02d:%02d:%02dZ %-5s request=%05d %s took=%dms\n",
      i / 3600, i / 60 % 60, i % 60, levels[i * 5 % 7 + 1], i, requests[i * 3 % 5 + 1], i * 37 % 900
  }
}' >server.log

cat >wide.txt <<'END'
Chinese    你好，世界  终端里的宽字符
Japanese   こんにちは世界  ターミナルの全角文字
Korean     안녕하세요 세계  터미널의 넓은 문자
Emoji      😀 🚀 🎉 🐙 🍕
Joined     👩‍💻 👨‍👩‍👧 🏳️‍🌈 👍🏽 🇳🇱
Combining  é ñ ü (each a letter and a mark)
Borders    ┌──────┬──────┐
           │ 你好 │ 😀   │
           └──────┴──────┘
END

cat >links.txt <<'END'
A web page:        https://example.com/
With a query:      https://example.com/search?q=web+shell&page=2#results
In parentheses:    (see https://example.com/docs)
On localhost:      http://localhost:5173/
On the loopback:   http://127.0.0.1:8000/status
Longer than a row: https://example.com/a/very/long/path/that/goes/on/and/on/until/it/wraps/onto/the/next/row/of/the/terminal/because/no/window/is/wide/enough/to/hold/all/of/it/at/once/even/on/a/large/screen/with/small/text.html
Not a link:        example.com
END

echo 'set -g mouse on' >.tmux.conf

find . -exec touch --no-dereference --date=2026-01-20T09:30:00Z {} +
