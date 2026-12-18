# SecFlow CWE Rule Authoring

**Version:** 1.0

Write a new detection rule for SecFlow: a Semgrep/Opengrep rule (YAML in `rules/`) mapped to one CWE, with its
test file. Use it when the user asks to **add, write or create a rule** or to **detect a new CWE / a new kind of
flaw** ("ajoute une règle pour CWE-22", "détecte les désérialisations dangereuses en C#", "écris une règle…").
To run a scan, use the CSFlow Workflows skill instead.

The rule is the product: SecFlow only finds what its rules describe, and the tests are what make a rule
trustworthy. Never deliver a rule without its test file, and never report it as working until the tests pass.

## Procedure

1. **Pin the weakness.** Name the CWE number and its official title (https://cwe.mitre.org/data/definitions/N.html)
   and the language(s). If the user gave only a description, propose the CWE and say so. Ask at most one short
   question, only if the language or the dangerous API is genuinely unclear.
2. **Look before writing.** List `rules/` and read the rules for the same CWE or the same language. Reuse their
   style. If an existing rule already covers the case, extend it (new `pattern-either` branch and new test lines)
   instead of writing a duplicate. Read one existing rule and its test file in full as a model.
3. **Write the test file first**: `rules/<famille>/cwe-<n>-<slug>[-<langage>].<ext>`, same stem as the rule.
   - at least **3 vulnerable lines**, each preceded by `// ruleid: <rule id>` (`#` in Python), covering the usual
     variants (concatenation, interpolated string, format call…);
   - at least **2 safe lines**, each preceded by `// ok: <rule id>`: the **exact fix the message recommends**, and
     a **near miss** that looks dangerous but is not (a literal, a constant command, a parameterised call);
   - the annotation comment sits on the line **directly above** the code it describes;
   - the file must be valid code in its language (imports, a class or function around the lines).
4. **Write the rule**: `rules/<famille>/cwe-<n>-<slug>[-<langage>].yaml` (template below).
5. **Run the tests**: `python secflow.py test-regles` (or `SecFlow.exe` users: ask the user to run it). Every line
   must be `✓`. If a test fails, fix the **rule**, never the test, unless the test itself was wrong — say which.
6. **Check for noise**: scan `exemples/` with the new rule
   (`opengrep scan --config rules/<famille>/<fichier>.yaml --no-git-ignore exemples`) and look at every
   finding. A rule that fires on safe code in the example project needs tightening before delivery.
7. **Update `README.md`**: add the CWE to the `rules/` tree in the "Règles" section.
8. **Report**: the two file paths, what the rule detects, **what it does not detect** (see Limits), and the test
   result line. Do not say "done" without the `✓` lines.

## Rule template

```yaml
rules:
  - id: secflow.<langage>.cwe-<n>.<slug>          # e.g. secflow.csharp.cwe-89.sql-construite
    languages: [<langage>]                          # python, csharp, c, java, javascript…
    severity: ERROR                                 # ERROR: exploitable; WARNING: risky; INFO: hygiene
    message: >-
      <Problème en une phrase> : <risque concret>. <Correction précise, avec l'appel exact à utiliser>.
    patterns:
      - pattern-either:
          - pattern: <variante dangereuse 1>
          - pattern: <variante dangereuse 2>
      - pattern-not: <forme sûre>                   # typically the same call with a literal "..."
    metadata:
      cwe:
        - "CWE-<n>: <Official CWE title, in English, exactly as on cwe.mitre.org>"
      category: security
      confidence: MEDIUM                            # HIGH only when false positives are very unlikely
      references:
        - https://cwe.mitre.org/data/definitions/<n>.html
```

## Conventions (always)

- **`metadata.cwe` is mandatory and its format is fixed**: `"CWE-<n>: <title>"`. SecFlow groups results by CWE
  from this field (`sarif_summary` node, HTML report, portal cards). A rule without it lands in "CWE inconnue".
- **Message in French**, 1 to 3 sentences: what is wrong, the risk, and the fix with the exact API to use.
  It is shown to developers in the report: no jargon without an example.
- **One rule file per CWE and language**; several rule ids in one file are fine when they share a CWE
  (see `rules/csharp/cwe-798-identifiant-csharp.yaml`).
- **Folders**: `c-memoire/` (C/C++ memory), `csharp/` (C#), `injections/` (Python injections), `secrets/`
  (Python secrets). Create a new family folder only for a new language or a new family of weaknesses.
- **Write only** the rule file, its test file and `README.md`. Do not change other rules, workflows or `exemples/`
  unless the user asks. Do not add vulnerable code to `exemples/mon-projet` unless asked; if asked, mark it
  `VOLONTAIRE` like the existing files.
- **Never copy rules from the Semgrep registry** (`semgrep/semgrep-rules`): their licence forbids use in a
  distributed product. Write the rule from the CWE description and the API documentation.

## Pattern toolbox

| Need | Use |
|---|---|
| any string literal | `"..."` (C#: also `$"..."` for interpolated strings; Python: `f"..."`) |
| any arguments | `...` inside a call: `Process.Start($FILE, ...)` |
| one expression to reuse or test | metavariable `$X`, `$CMD`… |
| several dangerous forms | `pattern-either` |
| exclude the safe literal form | `pattern-not: call("...")` |
| restrict a name or a literal's content | `metavariable-regex` (`regex: (?i).*(password|secret).*`) |
| "this argument is not a literal" | `metavariable-pattern` with `pattern: $X` + `pattern-not: '"..."'` |
| "only after / never after X in the same block" | `pattern-inside` / `pattern-not-inside` with `...` (see `cwe-88-arguments-csharp.yaml`) |
| user input flowing to a dangerous call | `mode: taint` with `pattern-sources`, `pattern-sinks`, `pattern-sanitizers` |

Lessons already learned in this repository:

- A short pattern such as `MD5.Create(...)` does **not** match the fully qualified call
  `System.Security.Cryptography.MD5.Create()`. Add a second pattern with a metavariable prefix
  (`$NS.MD5.Create(...)`, `new $NS.SHA1Managed(...)`) and a qualified `ruleid:` case in the test file.
- When matching a **literal's content** (`'"$STR"'` + `metavariable-regex`), add `options: constant_propagation: false`,
  or every use of a constant holding that literal is reported too.
- A concatenation `"a" + $X + "b"` is not matched by `"a" + $X`: list both forms.
- **C#: properties cannot be matched.** No pattern matches a property declaration (`string P => …;` or
  `{ get => …; }`), so a comparison with such a property cannot be tied to its value. Flag the declaration
  itself with a narrow `pattern-regex` instead (see `rules/csharp/cwe-636-echec-ouvert-csharp.yaml`), and say
  so in the test file. Fields (`string P = …;`) do work inside `pattern-inside: class $C { ... }`.
- **Configuration files** (`web.config`, `appsettings.json`, `.properties`…) are not code: use `languages: [regex]`
  with `pattern-regex`, and limit the rule to those files with `paths: include: ["*.config", "*.json"]`. Exclude
  empty values and placeholders (`#{…}`, `${…}`, `__…__`, `%…%`). Annotate tests with the file's own comment
  (`<!-- ruleid: … -->` in XML); in a JSON test file `// ruleid: …` works, as the rule does not parse it. See
  `rules/csharp/cwe-13-mot-de-passe-config.yaml`, which has one test file per format.
- SecFlow runs **Opengrep** (`opengrep scan`, `opengrep test rules`), not Semgrep: same rule format. Opengrep has
  no `--metrics` option; do not add one. (With Semgrep, `semgrep --test` takes one target file per call.)
- Test a pattern quickly before writing the rule: `opengrep scan --lang csharp -e '<pattern>' <file>`.
  "Invalid pattern" means the parser does not accept that form at all: try another, do not insist.
- Taint mode follows data **within one function** by default; across functions in the same file only with
  Opengrep `--taint-intrafile`; never across files. Say so in the Limits of your report.

## Limits to state in the report

Name what the rule misses, concretely: other APIs doing the same thing, data built in another function or file,
wrappers, dynamic calls. A rule that claims more than it checks gives a false sense of safety.
