# check-model notes

- **Read-only and offline.** No model is loaded or run, Ollama is not asked anything, its
  settings are never changed, and nothing leaves the PC.
- **Red (Stop):** a model file whose contents do not match its SHA-256 name; a manifest that
  names a file in a way Ollama never does; ModelScan finding a CRITICAL or HIGH operation;
  Ollama listening on the network. **Amber (Caution):** a missing file; weights that are not
  GGUF; a suspicious SYSTEM prompt or template; any pickle-based file, even when ModelScan
  finds nothing; Python files next to a model; a file named .gguf that is not GGUF inside;
  ModelScan missing or unable to read a file.
- **SYSTEM prompt check is pattern matching.** It flags text that tells the model to keep
  things from you, ignore instructions or safety rules, quietly add things to answers, plus
  web addresses, commands, mentions of passwords or keys, invisible characters and very long
  prompts. It shows the prompt so you can read it; it cannot judge meaning, so a clean result
  is not proof.
- **Both Ollama manifest folders are read:** `manifests` and the newer `manifests-v2`. A model
  listed in both is checked once.
- **Pickle files stay amber after a clean scan** on purpose: a scan finds known dangerous
  operations but cannot prove a pickle is safe. Use safetensors or GGUF where one exists.
- **A model folder cannot switch ModelScan's checks off.** ModelScan reads a
  `modelscan-settings.toml` from the folder it is started in, so HaltLaunch starts it from
  its own folder, never from the model's.
- **Time:** hashing runs at disk speed; the 4.3 GB llama3 took 6 seconds here, so a 36 GB
  model should take about a minute.
- **Not covered:** GGUF files are checked by their first four bytes only, not parsed; the
  metadata inside a GGUF (including any chat template stored there) is not read.

