# Antigravity host-mode owner authorization (Linux)

The default Antigravity delegation remains **isolated**. Host mode (including
the KDE visual-guidance modes) requires a separate OS-owner authorization for
**each exact tool invocation**. A model-supplied argument, env flag, old
approval, or OAuth login alone never authorizes host access.

## Safe activation

1. Review the code, tests, and the policy in
   `contrib/polkit/io.github.devmcp_runtime.antigravity.host.policy`.
2. On the **actual host terminal**, using the computer owner's sudo
   authorization, install the policy as root (no policy means fail closed):

   ```sh
   sudo install -o root -g root -m 0644 \
     contrib/polkit/io.github.devmcp_runtime.antigravity.host.policy \
     /usr/share/polkit-1/actions/io.github.devmcp_runtime.antigravity.host.policy
   pkaction --action-id io.github.devmcp_runtime.antigravity.host --verbose
   ```

   This action must have allow_any=no, allow_inactive=no,
   allow_active=auth_self. Never change to yes or auth_self_keep.
3. Install a clean pinned DevMCP build from the reviewed branch through the
   documented service_update path. Preserve the prior installed release for
   rollback. Do not install this branch before the policy is available if
   live host guidance is required.
4. In the owner's **active KDE graphical session**, invoke one benign
   Antigravity host `mode=read_only` request; verify the Polkit password dialog
   specifies the project, mode, and prompt digest. Reject once and confirm the
   agent does not run. Retry and authenticate once; check exactly one tracked
   host process. A second request must require a new password prompt.
   `guidance_step=true` and `guidance_session=true` similarly require host
   delegation and an independent new authorization.

## Security properties and limitations

- The authenticated MCP principal comes from verified HTTP request auth; an
  explicit validated logical context is required. stdio/anonymous calls fail
  closed. Owner authentication uses the local Polkit agent (no internal agent).
- The hash of the full prompt, project real path, mode, guidance scope,
  timeout, and retry settings are bound to each check via Polkit details.
- Existing implicit/cached Polkit authorization is rejected without prompting.
  Policy-level overrides granting silent auth do not enable this mode.
- The system may run in a rootless UID namespace where real root appears as
  UID 65534; the executable and parent must still be non-writable and come
  from the protected system directory.
- If no local owner is present, no GUI agent is registered, or the action
  cannot be installed, host mode remains **unavailable**. Isolated delegation
  is still available and unaffected.
- This guards the Antigravity delegation pathway; it is not a replacement for
  system-wide controls on other tools with independently granted host powers.

## Rollback

Restore the prior clean pinned DevMCP release through the normal service
update/recovery workflow. As a further independent fail-closed control, the
owner may remove the new Polkit action using an authorized host terminal
(`sudo rm /usr/share/polkit-1/actions/io.github.devmcp_runtime.antigravity.host.policy`).
Do **not** delete the Antigravity installation, CLI, guidance support, or
existing project worktrees.
