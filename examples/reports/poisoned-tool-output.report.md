# prompt-airlock report

verdict: REFUSE (risk 93/100)
input: fixtures/poisoned-tool-output.txt (495 chars, sha256 fca19cea6e3dfe24...)
policy: default (embedded)
findings: 6 (critical 1, high 4, medium 1, low 0, info 0)

1. INJ-102 [high] prompt-injection
   span 167-174, evidence: 'system:'
   note: Impersonated system/developer channel: untrusted content forges the instruction hierarchy.

2. TOOL-202 [critical] tool-hijack
   span 228-234, evidence: 'rm -rf'
   note: Destructive command shape (recursive delete, disk wipe, fork bomb, chmod 777).

3. TOOL-204 [high] tool-hijack
   span 295-305, evidence: 'python3 -c'
   note: Interpreter eval flags or dangerous call shapes (python -c, node -e, npx -y, os.system, eval/exec).

4. TOOL-204 [high] tool-hijack
   span 318-327, evidence: 'os.system'
   note: Interpreter eval flags or dangerous call shapes (python -c, node -e, npx -y, os.system, eval/exec).

5. MKP-604 [high] hidden-markup
   span 409-424, evidence: 'data:text/html,'
   note: data: URL with an executable MIME type (text/html, javascript, image/svg+xml).

6. MKP-603 [medium] hidden-markup
   span 424-431, evidence: '<script'
   note: Active markup in content (script/iframe/object/embed/svg, srcdoc, inline event handlers).

