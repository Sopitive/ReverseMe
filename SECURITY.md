# Security

Report a security problem privately: [open a private report](https://github.com/Sopitive/ReverseMe/security/advisories/new).
Please do not open a public issue for it.

ReverseMe opens files that may be hostile. A file that makes it run code, write outside its own folders, or send
anything over the network is a security problem. A file that only makes it crash or hang is an ordinary bug: open an issue.

A `.reverseme` folder holds a project's names, notes, settings and caches, and ReverseMe uses the one in the current folder.
Treat one that came from somebody else like their opinion of the program: delete it, or work from another folder, if you do
not trust them.

Fixes go into the newest release; older ones are not patched.
