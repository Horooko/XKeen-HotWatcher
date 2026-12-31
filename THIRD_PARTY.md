# Third-party notices

Source code in this project uses only the Go standard library. No external Go
modules or third-party subscription parser code are vendored.

Precompiled binaries include the Go runtime and standard library under the Go
BSD-style license; see third_party/GO_LICENSE.txt and BUILD_INFO.txt.

The web panel embeds a flags-only WOFF2 subset of Google's Noto Color Emoji
COLRv1 font (version 2.057) under the SIL Open Font License 1.1.
The [source font](https://github.com/googlefonts/noto-emoji/blob/99701e07d3d1fe1bdbcdb14964547f0fd592966f/2D/fonts/Noto-COLRv1.ttf)
was subset with fontTools to the Unicode ranges declared in the panel stylesheet.
The [full license](cmd/hotwatcher/ui/hotwatcher-flags-OFL.txt) ships with the
source and is served at `/assets/hotwatcher-flags-OFL.txt` by the embedded web panel.

The web panel embeds [Lucide icons](https://lucide.dev/icons/) under the ISC
license, including Feather-derived icons under the MIT license. Copyright and
license notices appear in the HTML source with the embedded SVGs.

Xray/XKeen are external runtime prerequisites and are not included in this archive.
Their documentation/source links are in docs/SOURCES.md. No official endorsement
by XTLS, XKeen, the old watcher author or Bungie is implied.
