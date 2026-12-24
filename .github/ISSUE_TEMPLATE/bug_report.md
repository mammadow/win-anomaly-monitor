---
name: Bug report
about: Something does not work, or an event is wrong or missing
labels: bug
---

**What happened, and what did you expect?**

**How can it be reproduced?**

**Version and system**

Output of `resmon --version`, your Windows version, and your GPU if it is about the GPU.

**Event or log**

For a wrong event, the output of `resmon report -v -n 5`. For a crash of the monitor, the last
lines of `data\monitor.log`. Both can contain process names, script names and window titles, so
remove what you do not want to publish.
