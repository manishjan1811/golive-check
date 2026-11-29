# Third-party notice: nuclei-templates

`data/exposures.json` contains a converted subset of the matchers (paths, words, regexes, status codes) of about 115 templates from [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates), commit `18266dea5f311d16b0855a36f57a47bb6c4e8fa1`. GoLive Check converted them to its own JSON format with `scripts/build-exposures.mjs`; every probe keeps the path of its template in `src`. The names, "why" and "fix" texts are written by GoLive Check, not taken from the templates.

The templates are released under the MIT licence below.

---

MIT License

Copyright (c) 2025 ProjectDiscovery, Inc.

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
