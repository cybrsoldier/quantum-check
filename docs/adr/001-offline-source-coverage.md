# Offline language checks

Use the standard Go syntax parser for Go. TypeScript, Python and Java use a small lexical matcher that excludes comments and strings from call sites. It returns unknown for static cues. This keeps the program pure Go, preserves existing JavaScript behavior, and avoids executing language tools or dependency installers. Replace lexical rules individually when a maintained parser can be qualified. Keep parser gaps visible in the report.
