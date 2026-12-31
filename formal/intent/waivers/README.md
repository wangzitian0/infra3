# Obligations that may fall, one file for each requirement

An obligation listed here may fall to one named state. Only the owner adds a line.
`python3 -m formal.engine ratchet --base <ref>` reads it. Each entry of `waivers`: `id`, `to`
(`assumed`, `not_built`, `cannot_tell` or `gone`), `reason`, `decided_on`. A new assumption is
`id: assumption:<symbol>`, `to: assumed`. A formula that no longer stands for a sentence is
`id: sentence:<law>/<digest>#clause:<law>/<tag>`, `to: gone`. Remove a line once what it excused is
back; the ratchet fails on it.
