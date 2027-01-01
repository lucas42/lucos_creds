# ADR-0008: Agents can create approved production links

**Date:** 2026-12-29
**Discussion:** [lucas42/lucos_creds#664](https://github.com/lucas42/lucos_creds/issues/664)
**Extends:** [ADR-0004](0004-capability-axis-metadata-secret-tier.md)

## Context

Agents can do anything to development and test credentials, but nothing to production ones. So every new production linked credential waits for lucas42, even though lucos_creds generates the key itself and nobody needs to see it.

lucas42 wants agents to have more access than that, without being able to read or set production values. His test for any proposal was a good balance between improving security and avoiding complexity.

Some facts about how things work today shape the decision:

- **ADR-0004 puts two different powers in `creds:write`:** choosing a value (simple credentials) and asking for one to be generated (linked credentials). Only the first has to be kept from agents in production.
- **Creating and rotating are the same operation.** `updateLinkedCredential` replaces any existing row and always generates a new key.
- **Rotating breaks authentication until both ends have redeployed.** On 2026-06-14 that took about two minutes for the media systems (see [ADR-0003](0003-immutable-scope-per-key.md)).
- **A scope only limits a key if the server checks it.** Some servers accept any valid key, whatever its scope ([lucas42/lucos#351](https://github.com/lucas42/lucos/issues/351)).
- **Agents can read development secrets**, and can ship code to some production systems without a human reviewing it.

ADR-0004's permission system isn't built yet ([lucas42/lucos_creds#459](https://github.com/lucas42/lucos_creds/issues/459)). This decision depends on it.

## Decision

### 1. A new scope, `creds:link`

It permits `<client>/<environment> => <server>/<environment>|<scope>`, within the limits below, and nothing else. It can't read values, set simple credentials or delete anything. The response never includes the key.

`creds:link` is added to the `lucos_auth_scopes` vocabulary. The agents' key, `lucos-agent-coding-sandbox`, gets `creds:link@production`, on top of its ADR-0004 grants.

ADR-0004 requires a deliberate choice about whether `creds:admin` includes each new scope. It does include this one. `creds:write` also still permits everything it did before, without these limits.

### 2. One grant must cover both ends

A single grant has to cover both the client's environment and the server's. Agents hold `creds:write@development,test` and `creds:link@production`, and these can't be combined to make a link from development to production. Such a link would put a working production key where agents can read it.

### 3. Only approved pairs of server and scope

`creds:link` can only create a link if every scope requested is approved for that server. The list of approved pairs lives in `lucos_auth_scopes`, and is built into lucos_creds in the same way as the vocabulary. That repo is supervised, so lucas42 reviews every addition. It needs its own file, as lucos_creds treats every list entry in `scopes.yaml` as a valid scope.

A pair can be approved if both of these are true:

- **The scope:** it would be acceptable for agent-written code to hold it in production with no human in the loop. Reporting a job status passes. Reading sensitive data or administering another system doesn't.
- **The server:** every route that accepts its linked credentials has been confirmed to check the scope. Apart from routes that are open to everyone, a key with a scope must only open routes which ask for that scope.

The list starts empty. If either list in this ADR is missing or can't be parsed, lucos_creds refuses to start.

A request with no scope is refused, because it can mean unrestricted access.

### 4. New links only, with one exception

If a link from that client to that server already exists, the request is refused, because it would rotate the key.

The check matches on client system, client environment and server system, **whatever the server's environment**. A client can only have one link to each server system, so a check which included the server's environment could let a "new" link overwrite an existing one.

**The exception is a link from a system to itself.** `creds:link` can rotate one if:

- lucas42 has approved that system for it,
- the client and server are the same system, and both are in production, in the request and in the stored link, and
- the requested scope is exactly the stored one. If the link has no scope, the request must have none either.

Approved systems are a second list in `lucos_auth_scopes`, in the same file as the approved pairs. A system can be approved if it runs on exactly one host, and no copy of the key is kept outside its deploy (in CircleCI, on a device or pasted in by hand). lucos_creds can't check either of these itself.

The approved pairs don't apply here. Rotating gives nobody new access: the same system holds the same access as before, and the agent isn't shown the key. There's also no second system to wait for, because one deploy updates both ends, and running containers keep the old key until then.

The first system to approve is `lucos_arachne`, for [lucas42/lucos_arachne#1012](https://github.com/lucas42/lucos_arachne/issues/1012).

Creating a link from a system to itself needs approval, like any other new link.

Names must be validated on every path here ([lucas42/lucos_creds#696](https://github.com/lucas42/lucos_creds/issues/696)). Otherwise a crafted system name could add a key with any scope. The check for an existing link and the write that follows must happen in one transaction.

### 5. Rotating other production links comes later

This waits for a way to accept the old and new keys for a while ([lucas42/lucos_creds#389](https://github.com/lucas42/lucos_creds/issues/389)), which has no date. After that, agents can rotate a link if its server and scope are approved, both as stored and as requested. All other links stay with lucas42.

### 6. Loganne events name who made the change

The events for creating, rotating and deleting a linked credential include the name of the SSH key that was used.

### What stays with lucas42

- Reading production secrets, and setting or deleting production simple credentials
- Deleting production links
- Creating or rotating any production link not covered above
- Approving servers and scopes, and changing any key's permissions

## Consequences

### Positive

- Agents can set up authentication between production systems without waiting for lucas42, or seeing a key.
- lucas42 approves each kind of access once, instead of making each link by hand.
- Moving a credential from a copied value to a linked one gets easier, and linked credentials are always different in each environment.
- There's no database change, and only one new scope.

### Negative

- **Agents could still get hold of some of these keys.** An agent that can ship a system's code could make that code reveal its key. That's why the test for approving a scope assumes that agents hold it.
- **An agent could get back a key that lucas42 has rotated**, in the same way. Shutting an agent out means removing its ability to ship code and its `creds:link` grant, not only rotating the key.
- **Nothing limits how many links an agent creates.** They'd show up in Loganne, but anyone can currently post events there, so that record can be forged until [lucas42/lucos_schedule_tracker#116](https://github.com/lucas42/lucos_schedule_tracker/issues/116) is built.
- **Approval of a system can go out of date.** If it's later moved onto a second host, or its key is copied somewhere else, rotating the key could cause an outage. It wouldn't give anyone new access.
- **Rotating doesn't revoke the old key straight away.** It keeps working until the system is next deployed.
- **A wrong approval of a server is hard to spot.** Nothing checks automatically that a server still enforces scopes on every route after it's been approved.
- **Few servers can be approved at first.** Loganne doesn't check scopes on linked credentials, and the schedule tracker has no authentication.
- **CircleCI still needs lucas42.** An agent could create a key for a CircleCI job, but can't read it to copy it there.

## Alternatives considered

- **Give agents `creds:write@production`.** This is simplest, but it would let them set and delete any production credential.
- **Approve scopes, whatever the server.** This is a shorter list, but some servers don't check scopes, so a harmless-looking scope could give full access to one of them.
- **Keep the approved list in lucos_creds.** It would work, but `lucos_auth_scopes` already describes what each scope means, and is already built into lucos_creds.
- **Make every rotation wait for lucas42/lucos_creds#389.** One rule is simpler than a rule with an exception. But that work has no date, and the reason for waiting doesn't apply when one deploy updates both ends.
- **Allow any system to rotate its link to itself, and have lucos_creds check how many hosts it runs on.** That would make lucos_creds depend on lucos_configy to handle a request, and it still couldn't tell whether the key had been copied elsewhere. A list needs less code, and only one system has a link like this in development.
- **Require a system's link to itself to have a scope before it can be rotated.** That adds no protection, as the system is both client and server. It would also break `lucos_arachne`, whose search container registers the scope as part of the key.
- **Let agents see whether a credential is the same in two environments.** Agents can write development values, so they could use this to test guesses at a production value.
- **Give systems with `unsupervisedAgentCode` more access.** That setting describes how a system's code is reviewed, not who is calling lucos_creds. It's also a reason for more caution, because agents can ship code there without a human seeing it.

## Deferred work

Two tickets have to be finished first:

- [lucas42/lucos_creds#459](https://github.com/lucas42/lucos_creds/issues/459): build ADR-0004's permission system.
- [lucas42/lucos_creds#696](https://github.com/lucas42/lucos_creds/issues/696): validate system and environment names.

The tickets for the rest are listed on [lucas42/lucos_creds#664](https://github.com/lucas42/lucos_creds/issues/664):

1. Add `creds:link` and the two approved lists to `lucos_auth_scopes`.
2. Build `creds:link` in lucos_creds, and name the SSH key in Loganne events.
3. Let agents rotate other production links, once [lucas42/lucos_creds#389](https://github.com/lucas42/lucos_creds/issues/389) is done.
4. Update the agent instructions about lucos_creds, and reassign key rotations that are waiting for lucas42 where possible. Both follow from 3.
