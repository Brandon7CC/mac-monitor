#!/usr/bin/python3 -B
#
#  generate-collection-vectors.py
#  Mac Monitor
#
#  Writes the expansion vectors IndicatorCollectionVectorTests checks Mac
#  Monitor's collections against: collections and a predicate that uses them,
#  each with the text the indicators repository's mmilib expands it to, or
#  "refused" when mmilib refuses it. mmilib is imported from the indicators
#  repository's checkout by path and run without writing bytecode, so the
#  checkout is left as it was. Commit only the fixture.
#
#  Usage: generate-collection-vectors.py [INDICATORS_REPOSITORY]
#         The repository defaults to mac-monitor-indicators beside this one.
#  Output: SutroESFrameworkTests/Fixtures/Collections/collection-vectors.json
#
#  Created by Brandon Dalton on 12/9/26.
#

import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True

PROJECT = Path(__file__).resolve().parent.parent.parent
OUTPUT = PROJECT / "SutroESFrameworkTests" / "Fixtures" / "Collections" / "collection-vectors.json"


def collection(name, entries, holds="other", case_insensitive=False):
    """
    - Parameters:
      - name: Its name.
      - entries: Its entries, each a kind and a value.
      - holds: What its values are.
      - case_insensitive: Does every entry ignore case?
    - Returns: The collection as Mac Monitor saves one.
    """
    return {"name": name, "description": f"The {name.replace('_', ' ')}.", "holds": holds,
            "caseInsensitive": case_insensitive,
            "entries": [{"kind": kind, "value": value} for kind, value in entries]}


SHELLS = [("literal", "/bin/sh"), ("subpath", "/usr/local/bin"), ("literal", "/bin/zsh"), ("suffix", "/python3"),
          ("home", ".zshrc"), ("literal", "/bin/bash")]
EVERY_KIND = [("literal", "/l"), ("subpath", "/s"), ("prefix", "/p"), ("suffix", ".x"), ("contains", "c"),
              ("like", "/l*"), ("home", "h"), ("home_subpath", "hs"), ("home_prefix", "hp")]

#: Every collection a case can use, by name.
COLLECTIONS = {each["name"]: each for each in [
    collection("signing_ids", [("literal", "com.apple.Safari"), ("literal", "com.google.Chrome"),
                               ("literal", "org.mozilla.firefox")], "processes"),
    collection("download_tool", [("literal", "curl")], "processes"),
    collection("launch_folders", [("subpath", "/Library/LaunchAgents"), ("subpath", "/Library/LaunchDaemons")],
               "paths"),
    collection("temporary_folders", [("prefix", "/private/tmp/"), ("prefix", "/private/var/folders/")], "paths"),
    collection("script_suffixes", [("suffix", ".sh"), ("suffix", ".command"), ("suffix", ".py")], "fileTypes"),
    collection("secret_words", [("contains", "password"), ("contains", "token")], "commandLines"),
    collection("plist_patterns", [("like", "/Library/*/com.*.plist")], "paths"),
    collection("ssh_files", [("home", ".ssh/authorized_keys"), ("home", ".ssh/id_rsa")], "paths"),
    collection("agent_folders", [("home_subpath", "Library/LaunchAgents")], "paths"),
    collection("browser_data", [("home_prefix", "Library/Application Support/Google")], "paths"),
    collection("shells", SHELLS, "paths"),
    collection("shells_any_case", SHELLS, "paths", case_insensitive=True),
    collection("browser_names", [("literal", "Safari"), ("literal", "Google Chrome")], "processes",
               case_insensitive=True),
    collection("script_runner", [("literal", "osascript")], "processes", case_insensitive=True),
    collection("bands", [("like", "*/bands/*")], "paths", case_insensitive=True),
    collection("remote_hosts", [("suffix", ".onion"), ("literal", "api.example.com"), ("contains", "pastebin")],
               "hosts"),
    collection("argument_counts", [("literal", "1"), ("literal", "2")]),
    collection("odd_names", [("literal", "Café"), ("literal", "It's here"), ("suffix", " (1)"),
                             ("contains", "naïve")], "processes"),
    collection("nothing", []),
    collection("argument_words", [("literal", "-c"), ("literal", "-e")], "commandLines"),
    collection("flag_words", [("contains", "--load"), ("literal", "-x")], "commandLines", case_insensitive=True),
    collection("repeated_entries", [("literal", "/a"), ("suffix", "/a"), ("literal", "/a"), ("prefix", "/p"),
                                    ("literal", "/b"), ("suffix", "/a")], "paths"),
    collection("unicode_names", [("literal", "日本"), ("literal", "👩\u200d💻"), ("contains", "naïve"),
                                 ("suffix", "Ω"), ("literal", "\u00e9"), ("literal", "e\u0301")], "processes"),
    collection("home_kinds", [("home", ".zshenv"), ("home_subpath", "Library/LaunchAgents"),
                              ("home_prefix", "Library/Caches")], "paths"),
    collection("like_patterns", [("like", "*/bin*/sh"), ("like", "py*")], "paths", case_insensitive=True),
    collection("every_kind", EVERY_KIND, "paths"),
    collection("every_kind_any_case", EVERY_KIND, "paths", case_insensitive=True),
    collection("connective_values", [("literal", "a b"), ("contains", " AND "), ("suffix", " OR x"),
                                     ("literal", "(")], "other"),
    collection("dollar_values", [("literal", "$script_suffixes"), ("contains", "IN $signing_ids")], "other"),
]}

#: Each case: what it checks, the collections it has, and its predicate.
CASES = [
    ("Literals join into one IN set", ["signing_ids"], "process.signing_id IN $signing_ids"),
    ("One literal is one ==", ["download_tool"], "process.executable.name IN $download_tool"),
    ("A subpath is the folder and what's in it", ["launch_folders"], "target_path IN $launch_folders"),
    ("A prefix", ["temporary_folders"], "process.executable.path IN $temporary_folders"),
    ("A suffix", ["script_suffixes"], "target_path IN $script_suffixes"),
    ("Contains", ["secret_words"], "event.exec.command_line IN $secret_words"),
    ("Like", ["plist_patterns"], "target_path IN $plist_patterns"),
    ("Home", ["ssh_files"], "target_path IN $ssh_files"),
    ("A home subpath", ["agent_folders"], "target_path IN $agent_folders"),
    ("A home prefix", ["browser_data"], "target_path IN $browser_data"),
    ("Literals go where the first one is", ["shells"], "process.executable.path IN $shells"),
    ("Kinds that match any value on a field that isn't a path", ["remote_hosts"],
     "event.new_flow.remote_hostname IN $remote_hosts"),
    ("Case-insensitive literals are each ==[c]", ["browser_names"], "process.executable.name IN $browser_names"),
    ("One case-insensitive literal", ["script_runner"], "process.executable.name IN $script_runner"),
    ("Every kind case-insensitive", ["shells_any_case"], "process.executable.path IN $shells_any_case"),
    ("A case-insensitive like", ["bands"], "target_path IN $bands"),
    ("ANY on a list of strings", ["secret_words"], "ANY event.exec.args IN $secret_words"),
    ("ANY on the lineage's paths", ["launch_folders"], "ANY lineage.paths IN $launch_folders"),
    ("ANY on the launched-by parent's paths", ["temporary_folders"], "ANY launched_by.paths IN $temporary_folders"),
    ("A lineage field", ["secret_words"], "lineage.process.command_line IN $secret_words"),
    ("NOT before a use", ["script_suffixes"], "event.create != nil AND NOT target_path IN $script_suffixes"),
    ("NOT before ANY", ["shells_any_case"], "event.exec != nil AND NOT ANY lineage.paths IN $shells_any_case"),
    ("NOT before a use among alternatives", ["script_suffixes"],
     'target_path ENDSWITH ".x" OR NOT target_path IN $script_suffixes'),
    ("NOT before a group of uses", ["signing_ids", "launch_folders"],
     "event.exec != nil AND NOT (process.signing_id IN $signing_ids OR process.executable.path IN $launch_folders)"),
    ("A use joined by AND", ["launch_folders"], "event.create != nil AND target_path IN $launch_folders"),
    ("A use among alternatives", ["script_suffixes"], 'target_path ENDSWITH ".x" OR target_path IN $script_suffixes'),
    ("Uses in an OR group inside AND", ["script_suffixes", "temporary_folders"],
     "event.exec != nil AND (target_path IN $script_suffixes OR process.executable.path IN $temporary_folders)"),
    ("A use in an AND group inside OR", ["script_suffixes"],
     "event.exec != nil OR (target_path IN $script_suffixes AND process.audit_token.pid > 1)"),
    ("A use after AND in a list that has OR too", ["script_suffixes"],
     "event.exec != nil OR event.create != nil AND target_path IN $script_suffixes"),
    ("A use alone in parentheses", ["launch_folders"], "event.create != nil AND (target_path IN $launch_folders)"),
    ("Two collections in one predicate", ["signing_ids", "launch_folders"],
     "event.create != nil AND process.signing_id IN $signing_ids AND target_path IN $launch_folders"),
    ("One collection used twice", ["launch_folders"],
     "event.rename.source.path IN $launch_folders OR event.rename.destination.existing_file.path IN $launch_folders"),
    ("An array's count", ["argument_counts"], "event.exec != nil AND event.exec.args.@count IN $argument_counts"),
    ("Inside a SUBQUERY of strings", ["secret_words"],
     "SUBQUERY(event.exec.args, $arg, $arg IN $secret_words).@count > 0"),
    ("Inside a SUBQUERY of objects, after AND", ["secret_words"],
     "SUBQUERY(event.exec.certificate_chain, $cert, $cert.summary != nil AND $cert.summary IN $secret_words)"
     ".@count > 0"),
    ("Values with spaces, quotes and accents", ["odd_names"], "process.executable.name IN $odd_names"),
    ("A predicate over several lines", ["launch_folders"],
     "event.create != nil\n    AND target_path IN $launch_folders"),
    ("A predicate that uses no collection", ["launch_folders"],
     'event.exec != nil AND process.executable.path == "/bin/sh"'),
    ("A name that's no collection's", ["launch_folders"], "target_path IN $nowhere"),
    ("A path kind on a field that isn't a path", ["launch_folders"], "process.signing_id IN $launch_folders"),
    ("A home kind on a list of arguments", ["ssh_files"], "ANY event.exec.args IN $ssh_files"),
    ("A path kind on a SUBQUERY's string", ["temporary_folders"],
     "SUBQUERY(lineage.paths, $folder, $folder IN $temporary_folders).@count > 0"),
    ("Lowercase in", ["signing_ids"], "process.signing_id in $signing_ids"),
    ("IN with an option", ["signing_ids"], "process.signing_id IN[c] $signing_ids"),
    ("A collection outside IN", ["signing_ids"], "process.signing_id == $signing_ids"),
    ("A collection with no entries", ["nothing"], "target_path IN $nothing"),
    ("IN with a SUBQUERY's variable", ["secret_words"], "SUBQUERY(event.exec.args, $arg, $arg IN $arg).@count > 0"),
    ("A sibling AND group before a use", ["script_suffixes"],
     "(event.exec != nil AND process.audit_token.pid > 1) OR target_path IN $script_suffixes"),
    ("A use first, then OR", ["script_suffixes"], "target_path IN $script_suffixes OR event.exec != nil"),
    ("A use first, then AND", ["script_suffixes"], "target_path IN $script_suffixes AND event.exec != nil"),
    ("Four deep, OR innermost", ["script_suffixes"],
     "a == 1 AND (b == 2 OR (c == 3 AND (d == 4 OR target_path IN $script_suffixes)))"),
    ("Four deep, AND innermost", ["script_suffixes"],
     "a == 1 OR (b == 2 AND (c == 3 OR (d == 4 AND target_path IN $script_suffixes)))"),
    ("A use alone in parentheses in an AND group inside OR", ["script_suffixes"],
     "a == 1 OR (b == 2 AND (target_path IN $script_suffixes))"),
    ("NOT before parentheses", ["script_suffixes"], "NOT (target_path IN $script_suffixes)"),
    ("NOT twice", ["script_suffixes"], "NOT (NOT target_path IN $script_suffixes)"),
    ("A NOT group before AND", ["script_suffixes"], "NOT (a == 1 OR target_path IN $script_suffixes) AND b == 2"),
    ("Two uses, OR then AND", ["script_suffixes", "launch_folders"],
     "target_path IN $script_suffixes OR target_path IN $launch_folders AND x == 1"),
    ("Two uses, AND then OR", ["script_suffixes", "launch_folders"],
     "target_path IN $script_suffixes AND x == 1 OR target_path IN $launch_folders"),
    ("A use first in a SUBQUERY, before AND", ["launch_folders"],
     "SUBQUERY(event.exec.fds, $fd, $fd.path IN $launch_folders AND $fd.fdtype == 1).@count > 0"),
    ("A use in a SUBQUERY, after OR", ["launch_folders"],
     "SUBQUERY(event.exec.fds, $fd, $fd.fdtype == 1 OR $fd.path IN $launch_folders).@count > 0"),
    ("A use after a SUBQUERY with its own, AND", ["script_suffixes", "launch_folders"],
     "SUBQUERY(event.exec.args, $s, $s IN $script_suffixes).@count > 0 AND target_path IN $launch_folders"),
    ("A use after a SUBQUERY with its own, OR", ["script_suffixes", "launch_folders"],
     "SUBQUERY(event.exec.args, $s, $s IN $script_suffixes).@count > 0 OR target_path IN $launch_folders"),
    ("ANY with literals", ["argument_words"], "ANY event.exec.args IN $argument_words"),
    ("ANY with one literal", ["download_tool"], "ANY event.exec.args IN $download_tool"),
    ("ANY case-insensitive among alternatives", ["flag_words"], "a == 1 OR ANY event.exec.args IN $flag_words"),
    ("ANY case-insensitive after AND", ["flag_words"], "a == 1 AND ANY event.exec.args IN $flag_words"),
    ("Repeated entries are left out", ["repeated_entries"], "target_path IN $repeated_entries"),
    ("Canonically equal spellings stay apart", ["unicode_names"], "process.executable.name IN $unicode_names"),
    ("Each home kind", ["home_kinds"], "target_path IN $home_kinds"),
    ("Case-insensitive patterns", ["like_patterns"], "event.exec.target.path IN $like_patterns"),
    ("Every kind", ["every_kind"], "target_path IN $every_kind"),
    ("Every kind case-insensitive", ["every_kind_any_case"], "target_path IN $every_kind_any_case"),
    ("Every kind on ANY lineage.paths", ["every_kind"], "ANY lineage.paths IN $every_kind"),
    ("Every kind on ANY launched_by.paths", ["every_kind"], "ANY launched_by.paths IN $every_kind"),
    ("Values with connectives and parentheses", ["connective_values", "script_suffixes"],
     "process.executable.name IN $connective_values OR target_path IN $script_suffixes"),
    ("Values with connectives and parentheses, AND", ["connective_values", "script_suffixes"],
     "process.executable.name IN $connective_values AND target_path IN $script_suffixes"),
    ("Values with $ and IN", ["dollar_values", "signing_ids"],
     "process.executable.name IN $dollar_values OR x IN $signing_ids"),
    ("TRUEPREDICATE OR a use", ["script_suffixes"], "TRUEPREDICATE OR target_path IN $script_suffixes"),
    ("A use's text in a string before it", ["script_suffixes"],
     'a == "x IN $script_suffixes" OR target_path IN $script_suffixes'),
    ("Parentheses in strings", ["script_suffixes"], 'a == "(" AND (b == ")" OR target_path IN $script_suffixes)'),
    ("NOT before a group with ANY", ["launch_folders"],
     "a == 1 OR NOT (ANY lineage.paths IN $launch_folders OR b == 2)"),
    ("A field ending in _path", ["launch_folders"], "event.exec.cwd_path IN $launch_folders"),
    ("A SUBQUERY variable's path", ["launch_folders"],
     "SUBQUERY(lineage.processes, $p, $p.path IN $launch_folders).@count > 0"),
    ("lineage.paths without ANY", ["launch_folders"], "lineage.paths IN $launch_folders"),
    ("A path kind on a field named paths", ["launch_folders"], "event.exec.target.paths IN $launch_folders"),
    ("An array's count before AND", ["argument_words"], "event.exec.args.@count IN $argument_words AND a == 1"),
    ("NOT before a use in an AND list", ["download_tool"], "a == 1 AND NOT target_path IN $download_tool"),
    ("NOT before a lone use", ["download_tool"], "NOT target_path IN $download_tool"),
    ("Runs of spaces", ["script_suffixes"], "a == 1   OR    target_path   IN   $script_suffixes"),
]


def vectors(tools):
    """
    - Parameter tools: The indicators repository's `tools` folder, which holds mmilib.
    - Returns: The fixture: each case with its collections and mmilib's expansion, or `refused`.
    """
    sys.path.insert(0, str(tools))
    from mmilib.collection import Collection, Library
    from mmilib.predicate import PredicateError

    cases = []
    for name, names, predicate in CASES:
        collections = [COLLECTIONS[each] for each in names]
        library = Library([Collection({"name": each["name"], "description": each["description"],
                                       "case_insensitive": each["caseInsensitive"],
                                       "entries": [{entry["kind"]: entry["value"]} for entry in each["entries"]]},
                                      Path(each["name"])) for each in collections], [])
        case = {"name": name, "collections": collections, "predicate": predicate}
        try:
            case["expanded"] = library.expand(predicate)
        except PredicateError:
            case["refused"] = True
        cases.append(case)
    return {"cases": cases}


def main():
    """Write the fixture from the repository named on the command line, or the one beside this checkout."""
    repository = Path(sys.argv[1]) if len(sys.argv) > 1 else PROJECT.parent.parent / "mac-monitor-indicators"
    tools = repository.resolve() / "tools"
    if not (tools / "mmilib" / "collection.py").is_file():
        sys.exit(f"No mmilib in {tools}. Usage: generate-collection-vectors.py [INDICATORS_REPOSITORY]")
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(vectors(tools), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {len(CASES)} cases to {OUTPUT.relative_to(PROJECT)}")


if __name__ == "__main__":
    main()
