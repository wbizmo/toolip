# Git hook integrations

Toolip checks the staged Git index by default. Install the trusted Toolip
package first; the hook never downloads packages or executes npm lifecycle
scripts on its own. The check is not proof that the whole repository is clean.

## Native Git and Husky

Run **toolip hook install** in the intended repository to install its managed
block. Inspect the effective hooks directory before consenting to the
installation. It preserves existing shell logic, refuses corrupt or non-shell
hooks and does not rewrite Git configuration, package.json or lockfiles.
Husky v9's generated dispatcher must already be installed; Toolip writes
the user-editable pre-commit hook, never generated dispatcher files.

To undo the setup, run **toolip hook uninstall**. It removes only Toolip's
managed block, preserves other shell content and does not remove an existing
hook file, its directory or Git config. A new Toolip-only hook becomes a
harmless shell stub. If someone has changed the effective hooks directory,
inspect and remove the old block from that former directory deliberately.

## lint-staged

Keep lint-staged's normal file-specific commands and call Toolip once from the
native or Husky pre-commit hook. Do not append staged filenames to Toolip's
command: it reads the index itself and must see partial staging and renames.
Run the Toolip check after any formatter has finished staging modifications if
you intend to validate those final bytes; avoid a second implicit scan through
lint-staged. A manually managed pre-commit hook can invoke:

    lint-staged || exit $?
    toolip pre-commit --path . || exit $?

The managed Toolip block runs before user logic by design. If lint-staged
mutates the index afterward, explicitly run a final Toolip check on the
resulting index. The default installer cannot guarantee subsequent hook code
will not alter the index.

Use the same command from Lefthook or Python pre-commit with an explicitly
installed local Toolip executable and no filename arguments. Do not auto-run
package installations or download an unpinned CLI during commit.
