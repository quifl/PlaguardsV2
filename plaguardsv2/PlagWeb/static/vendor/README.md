# Vendored assets

The dashboard serves everything it needs from this server: no page loads a font, a stylesheet or a script from
another host, so it works offline and a third party cannot see which pages you open.

| Package | Version | Licence | Taken from |
|---|---|---|---|
| Bootstrap (CSS only) | 5.3.3 | MIT, `licenses/bootstrap.LICENSE` | `npm/bootstrap@5.3.3/dist/css/bootstrap.min.css` |
| Bootstrap Icons | 1.11.3 | MIT, `licenses/bootstrap-icons.LICENSE` | `npm/bootstrap-icons@1.11.3/font/` |
| Roboto (400, 500) | @fontsource/roboto 5.3.0 | `licenses/roboto.LICENSE` | `npm/@fontsource/roboto@5.3.0/files/` |
| Raleway (600, 700) | @fontsource/raleway 5.3.0 | `licenses/raleway.LICENSE` | `npm/@fontsource/raleway@5.3.0/files/` |
| Poppins (400, 500) | @fontsource/poppins 5.3.0 | `licenses/poppins.LICENSE` | `npm/@fontsource/poppins@5.3.0/files/` |

Every file was downloaded from the jsDelivr npm mirror (`https://cdn.jsdelivr.net/npm/`) on 2026-11-10. The only edit is
that Bootstrap's trailing source-map comment was removed. To update one, download the new release, replace the file, and
refresh its hash here.

| File | Bytes | SHA-256 |
|---|---|---|
| `bootstrap/bootstrap.min.css` | 232,763 | `08c201b05ee368a22f9d0958b0ae03da23cb1bfda011b6611c70366dc50b7d51` |
| `bootstrap-icons/bootstrap-icons.min.css` | 85,875 | `f643d6fe7e679f9de3e16311600c5ef5cd6b098f7a3a8828fcc29255d2b33e62` |
| `bootstrap-icons/fonts/bootstrap-icons.woff` | 176,032 | `bb1de989b83970f6f4e54de1cd974c5cba55b73582da5e1b225a6d0edf029483` |
| `bootstrap-icons/fonts/bootstrap-icons.woff2` | 130,396 | `476adf42b40325098fcfa8b36ab3e769186bb4f6ce6a249753e2e1a9c22bf99e` |
| `fonts/fonts.css` | 1,143 | `160e6d2649def334ef46927fa105235a03fd61482c5a796f90edd97e42a1d805` |
| `fonts/poppins-latin-400-normal.woff2` | 7,884 | `7d93459d86585bfcdbb7e0376056226adb25821ee54b96236fe2123e9560929f` |
| `fonts/poppins-latin-500-normal.woff2` | 7,748 | `cd36de204aca2d5fa263a731f7c20009b5e3d754ba1f1e03c33e93a48f3e7446` |
| `fonts/raleway-latin-600-normal.woff2` | 22,816 | `0a66971e5a13d918e9b8cddd1da9a2490694c8f508f3546e4b200d700c7a136b` |
| `fonts/raleway-latin-700-normal.woff2` | 22,696 | `05844cd75b25917a8463edbffc9a952205d327775c54a6697745ababb14a10d7` |
| `fonts/roboto-latin-400-normal.woff2` | 21,884 | `425c0713a8176f92273d378599c7eac57de7fafabd4bd0ed457b70eb8f80d371` |
| `fonts/roboto-latin-500-normal.woff2` | 22,200 | `5bcc3aa180e7f26f643cd5b2621cd7c2de193d0661d913a94afd3d4881a7a34b` |
| `licenses/bootstrap-icons.LICENSE` | 1,093 | `0fb3e11bd57e896c5a512afd64864d28a37de45d19835016c87ca1ad19ead969` |
| `licenses/bootstrap.LICENSE` | 1,093 | `8c14611ae41ac6fd543c13349f22188eb12c69b3e59105c5eca3925a8e4eca3e` |
| `licenses/poppins.LICENSE` | 6,175 | `5c4a92c8f8ce0ab211f4c72889d82383c9644546115d9ba39a4f2d5b8f37014b` |
| `licenses/raleway.LICENSE` | 4,530 | `7bda8fcb7cfe5a162bb615e16bf4f94c7ef78de6f82ee44d219bf24a013b7ba2` |
| `licenses/roboto.LICENSE` | 4,512 | `84044c09058803d87a241bd28abb4ce30a433d7db9c27a04da3efad6a0ca539c` |
