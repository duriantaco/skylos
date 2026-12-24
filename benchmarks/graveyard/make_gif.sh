#!/bin/sh
# make_gif.sh DEMO.cast PAGE.png OUT.gif: the terminal run, then the page it wrote.
# Needs agg (https://github.com/asciinema/agg) and ffmpeg. PAGE.png is a browser screenshot of graveyard.html.
set -e
AGG=${AGG:-agg}
t=$(mktemp -d)
"$AGG" -q --theme github-dark --font-size 16 --idle-time-limit 10 --fps-cap 12 --last-frame-duration 1 "$1" "$t/term.gif"
size=$(ffprobe -v error -show_entries stream=width,height -of csv=p=0:s=x "$t/term.gif" | tr x :)
same="fps=12,scale=$size,setsar=1,format=rgb24"
ffmpeg -v error -y -i "$t/term.gif" -loop 1 -t 5 -i "$2" -filter_complex \
  "[0:v]tpad=stop_mode=clone:stop_duration=5.5,$same[a];[1:v]$same[b];[a][b]concat=n=2:v=1,split[x][y];[x]palettegen=max_colors=96[p];[y][p]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle" \
  "$3"
rm -r "$t"
