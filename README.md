# lucos_creds
A credential manager for lucos systems

> **⚠️ Operational note — updating lucos_creds' own production credentials**
>
> `lucos_creds` uses a self-deploy mechanism that keeps a base64 snapshot of its own production `.env` in a CircleCI environment variable (`LUCOS_DEPLOY_ENV_BASE64`). **If you update a `lucos_creds/production` credential, you must also update that CircleCI env var**, or the next deploy will silently revert your change. This does not apply to any other system.
>
> See the [runbook](https://github.com/lucas42/lucos/blob/main/docs/runbooks/update-lucos-creds-production.md) for the full procedure.


## Dependencies

* docker
* docker compose

## Build-time Dependencies

* [Golang](https://golang.org/)

## Running
`docker compose up --build`

## Adding an environment variable
**A missing environment variable must never stop lucos_creds from starting.** This applies to all three containers, and the only exception is `PORT`. Log an error when the variable is needed instead. If it's used to check access, keep refusing access without it.

Most lucos systems refuse to start when a variable is missing. lucos_creds can't, because it may have to be deployed when there's nowhere to fetch its settings from. Until it's running, nothing else can be built or deployed. See [ADR-0007](docs/adr/0007-server-generated-sidecar-keys-and-self-fetched-settings.md).

## Testing (server module)
Run from the `server` directory (`cd server`)
Run `go test ./src`

[![CircleCI](https://circleci.com/gh/lucas42/lucos_creds.svg?style=shield)](https://circleci.com/gh/lucas42/lucos_creds)

For code coverage, run tests with:
`go test ./src -coverprofile=coverage.out`
Then, to view coverage report in browser, run:
`go tool cover -html=coverage.out`

## Backing Up
Copy the directory from the docker host at /var/lib/docker/volumes/lucos\_creds\_store/\_data/

## Usage

### Setting or updating a credential

> **⚠️ Special case: if `system` is `lucos_creds` and `environment` is `production`**, this command alone is not sufficient. The deploy pipeline reads `.env` from a separate CircleCI env var snapshot (`LUCOS_DEPLOY_ENV_BASE64`) — if you don't also update that, the next deploy will silently revert your change. Follow the [runbook](https://github.com/lucas42/lucos/blob/main/docs/runbooks/update-lucos-creds-production.md) instead.

`ssh -p 2202 creds.l42.eu ${system}/${environment}/${key}=${value}`

* **system** is the slug of the github repository for system which uses this credential
* **environment** is the name of which environment being used (eg 'production' or 'development')
* **key** is the key of the credential.  Must be unique for the given system/environment combination. Gets normalised to all uppercase
* **value** is the value of the credential.

Note: only **value** gets encrypted at rest.  *DO NOT* place any sensitive data in the other fields

### Deleting a credential

`ssh -p 2202 creds.l42.eu ${system}/${environment}/${key}=`

* **system** is the slug of the github repository for system which uses this credential
* **environment** is the name of which environment being used (eg 'production' or 'development')
* **key** is the key of the credential to delete. Gets normalised to all uppercase

### Creating or updating a linked credentials between systems

`ssh -p 2202 creds.l42.eu "${clientsystem}/${clientenvironment} => ${serversystem}/${serverenvironment}"`

* **clientsystem** is the slug of the github repository for the system which will make requests with this credential
* **clientenvironment** is the name of the environment requests are being made *from* (eg 'production' or 'development')
* **serversystem** is the slug of the github repository for the system which will verify requests made with this credential
* **serverenvironment** is the name of the environment requests are being made *to* (eg 'production' or 'development')

Note: *DO NOT* place any sensitive data in these fields

To give the link scopes, add them after the server environment, separated by a `|`:

`ssh -p 2202 creds.l42.eu "${clientsystem}/${clientenvironment} => ${serversystem}/${serverenvironment}|${scope},${scope}"`

Which scopes a link to a `production` server can have depends on the client environment:

| Client environment | What's allowed |
|---|---|
| `production` | Anything, including no scope |
| `deploy` | Any known scopes, but at least one must be named |
| Anything else, including new environments | Only `:read` scopes, and at least one |

This is checked when a link is created or updated. Because `deploy` can write to production, an SSH key which isn't trusted with `production` mustn't be given access to `deploy` either.

The credential itself will be a randomly generated alphanumeric string.
For a given pair of serversystem/serverenvironment, multiple clientsystem/clientenvironments can be created.
For a given pair of clientsystem/clientenvironment, each serversystem can only have ONE serverenvironment

The clientsystem will have its .env file return the credential with the key "KEY_${serversystem}".
The serversystem will have its .env file return the credential in the key "CLIENT_KEYS", alongside any other clientsystems/clientenvironments which have a credential for that serversystem/serverenvironment combination.

### Populate an envfile for local development

`scp -P 2202 "creds.l42.eu:${PWD##*/}/development/.env" .`

(Worth aliasing in .bashrc for convenience)


### Populate as part of a deployment script to production

`scp -s -P 2202 -o BatchMode=yes $DEPLOY_USERNAME@creds.l42.eu:$CIRCLE_PROJECT_REPONAME/production/.env .`

* **DEPLOY_USERNAME** Set in personal circleci context `docker` (SSH key must be set up matching this user)
* **CIRCLE_PROJECT_REPONAME** Set by circleci - the name of the repositoriy being deployed


## References

* [Draft spec of SFTP that most stuff seems to support these days](https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-02)
* [Golang docs for built-in SSH package](https://pkg.go.dev/golang.org/x/crypto/ssh)