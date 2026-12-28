# PKI-in-a-box

PKI-in-a-box is a self-learning project for deploying PKI infrastructure from
scratch. The goal is a turnkey setup on current Red Hat Enterprise Linux (RHEL)
releases that allows a user to deploy sets of PKI infrastructure in isolation

The CA layout will let you define any number of root CAs, each with its own
list of subordinate CAs.

## Components

- [`offline-root/`](offline-root/README.md): air-gapped RHEL 10 KVM VM
  running a Dogtag root CA, built from the RHEL DVD ISO.
- [`subordinate-ca/`](subordinate-ca/README.md): RHEL 10 KVM VM on an
  isolated lab network running a Dogtag subordinate CA. The offline root signs
  its CSR, carried both ways on a transfer disk.
- [`lab-client/`](lab-client/README.md): RHEL 10 KVM VM on the lab network
  that requests a TLS server certificate from the subordinate for Cockpit.
- [`common/`](common): deploy script, transfer-disk script, TOML renderer,
  Kickstart template and guest helpers shared by all roles.
- [`tests/`](tests): unit tests for the shared Python code. Run them from the
  repository root with `python3 -B -m unittest discover -s tests`.
