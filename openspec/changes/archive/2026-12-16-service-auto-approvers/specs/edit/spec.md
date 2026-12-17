# Service auto-approvers

## ADDED Requirements

### Requirement: Edit service auto-approvers

Both auto-approver commands SHALL accept exactly one target from
`--service svc:NAME` (including `svc:*`), `--route CIDR`, and `--exit-node`.
Service edits SHALL use the exact key in `autoApprovers.services`.

#### Scenario: Merge service approvers

- **WHEN** add receives repeated approvers for `svc:*`
- **THEN** it appends only missing selectors in argument order
- **AND** an optional comment attaches to the wildcard member
- **AND** repeating the edit leaves the file unchanged

#### Scenario: Revoke service approvers

- **WHEN** remove targets a named service
- **THEN** it removes all occurrences of the requested selectors
- **AND** it deletes an emptied key and prunes empty uncommented containers
- **AND** other services, routes and exit nodes remain unchanged

#### Scenario: Reject invalid targets

- **WHEN** a service name is invalid or multiple targets are selected
- **THEN** the command reports a usage error and leaves the file unchanged
