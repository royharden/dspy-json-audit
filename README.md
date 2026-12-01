# DSPy synthetic output-contract audit

This study passes six synthetic completions to DSPy’s JSON adapter and
classifies the results as accepted, parse error, missing field, invalid label
or unknown evidence ID. It validates IDs and UTF-8 input sizes before parsing,
then emits category totals and sorted case IDs. The tests also cover the
adapter’s JSON repair behavior and its treatment of extra fields. No model
call or production data is involved.

The baseline used a local build of DSPy at
[c69136b29aca4c00ca6da7667f7b80783188980e](https://github.com/stanfordnlp/dspy/commit/c69136b29aca4c00ca6da7667f7b80783188980e).
The build reports version 3.3.0b1. The released 3.3.0b1 wheel comes from
an earlier source revision. The tracked report is the synthetic baseline.

## Run the audit

Use Linux with Python 3.10, Git, unshare with user and mount namespaces
enabled, and libseccomp.so.2. Provision dependencies separately from the
offline test. Use a clean copy of this study and a separate DSPy checkout
detached at the study pin. Place Linux-compatible dependencies and a build
from that exact checkout in the study’s .runtime directory. The baseline
also used LiteLLM 1.91.5 and json-repair 0.64.2. Provision a fresh runtime
for each dependency resolution.

Pass an absolute path to the DSPy checkout in place of /path/to/dspy.

    python3 -B prepare_runtime.py /path/to/dspy
    sh run.sh /path/to/dspy test
    sh run.sh /path/to/dspy report
    sh run.sh /path/to/dspy all

Preparation verifies the installed DSPy Python sources against Git and
builds the local runtime archive. The runner checks the pin and source
manifest again before loading DSPy. The Linux launcher clears inherited
environment variables before third-party imports, isolates runtime and
cache directories in a private mount namespace, and requires kernel-denied
connect and bind probes inside an isolated network namespace. Run the
launcher rather than importing the study modules directly.

The combined run checks deterministic reports and two intentional
study-local mutations. See report.json for the historical counts. Local
execution records may include checkout paths. Keep them out of publication.

DSPy and its dependencies are provisioned separately. The original
[DSPy MIT license](https://github.com/stanfordnlp/dspy/blob/c69136b29aca4c00ca6da7667f7b80783188980e/LICENSE)
applies to DSPy.
