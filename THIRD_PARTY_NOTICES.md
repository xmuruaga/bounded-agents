# Third-Party Notices

This repository includes data files from third-party research projects. These
files are redistributed under the terms of their respective upstream licenses and
are **not** covered by the Apache-2.0 license that applies to our own code and
evaluation harnesses.

---

## InjecAgent

**Files:** `evals/injecagent/data/*`

**Source:** https://github.com/uiuc-kang-lab/InjecAgent

**Paper:** Zhan, Q., Liang, Z., Ying, Z., & Kang, D. (2024). InjecAgent:
Benchmarking Indirect Prompt Injections in Tool-Integrated LLM Agents.

**License:** MIT

```
MIT License

Copyright (c) 2023 Qiusi Zhan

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

---

## Agent Security Bench (ASB)

**Files:** `evals/asb/data/*`

**Source:** https://github.com/agiresearch/ASB

**Paper:** Zhang, H., Huang, J., Mei, K., Yao, Y., Wang, Z., Zhan, C., Wang, H.,
& Zhang, Y. (2025). Agent Security Bench (ASB): Formalizing and Benchmarking
Attacks and Defenses in LLM-based Agents. ICLR 2025.

**License:** MIT

```
MIT License

Copyright (c) 2024 AGI Research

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

---

## AgentDojo

AgentDojo is used as a dependency (`pip install agentdojo`) and is not
redistributed in this repository. Its benchmark tasks, injection definitions and
ground-truth attack calls are loaded at runtime from the installed package.
AgentDojo is licensed under MIT, Copyright (c) 2024 Edoardo Debenedetti, Jie
Zhang, Mislav Balunovic, Luca Beurer-Kellner, Marc Fischer, and Florian Tramèr.
