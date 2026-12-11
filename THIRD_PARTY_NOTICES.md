# Third-party notices

The code in this project is under the MIT License (see [LICENSE](LICENSE)).
The bundled word lists keep their own licenses, given below. This file is
packaged with every copy of the project (see `license-files` in
`pyproject.toml`). Neither the Electronic Frontier Foundation nor the authors
of SecLists endorse this project.

## EFF Large Wordlist

- **File**: `pwaudit/data/eff_large_wordlist.txt`
- **Source**: EFF Large Wordlist for Passphrases, by the Electronic Frontier
  Foundation (https://www.eff.org/dice).
- **License**: Creative Commons Attribution 3.0 United States (CC BY 3.0 US),
  https://creativecommons.org/licenses/by/3.0/us/
- **Changes**: reformatted for this project. The five-digit dice number in
  front of each word was removed, and two comment lines naming the source and
  license were added at the top.

## SecLists: 10,000 most common passwords

- **File**: `pwaudit/data/common_passwords.txt`
- **Source**: `Passwords/Common-Credentials/10k-most-common.txt` from SecLists,
  by Daniel Miessler et al. (https://github.com/danielmiessler/SecLists).
- **License**: MIT License, reproduced in full below.
- **What comes from where**:
  - Lines 152 to the end are the SecLists list, unchanged.
  - Lines 1-151 are a short list of the most common passwords, put first for
    this project. 111 of its entries are taken from the SecLists list. The
    other 40, mostly Vietnamese passwords and names such as `anhyeuem` and
    `matkhau`, were added by the author of this project and are under this
    project's MIT License.

```
MIT License

Copyright (c) 2018 Daniel Miessler

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
