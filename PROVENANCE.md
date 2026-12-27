# Provenance and dependency review

Agent Cleaner originated as an agent-assisted, local implementation for this project. Earlier experimental versions were developed and tested on synthetic data before the Windows-native R14 candidate. This repository is a curated source distribution of that candidate: the implementation, launcher, synthetic fixtures, and tests, with redesigned public documentation.

The source review found Python standard-library dependencies (including Tkinter and Windows ctypes bindings) and calls to a locally installed Git executable for the optional worktree adviser. The repository does not redistribute Python, Tk, Git, third-party binaries, or an external package. Their respective licenses remain those of their own distributions.

The reviewed source and synthetic fixtures had no third-party copyright notices or external-source imports. The local development history and manifests establish continuity with the project baseline, not an exhaustive proof of originality of every line. No third-party source was identified for inclusion during the review. If a future contribution incorporates third-party work, identify its source and comply with its license before merging.

The MIT License applies to this project's distributed implementation and documentation. It does not relicense external tools or underlying system APIs.

The distribution excludes local agent histories, user data, logs from actual execution, internal reports, screenshots, private paths, previous release archives, and intermediate development scripts. The two example log/session files are deliberately synthetic fixtures.
