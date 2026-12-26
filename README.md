# PKI-in-a-box

PKI-in-a-box is a self-learning project for deploying PKI infrastructure from
scratch. The goal is a turnkey setup on current Red Hat Enterprise Linux (RHEL)
releases that allows a user to deploy sets of PKI infrastructure in isolation

The CA layout will let you define any number of root CAs, each with its own
list of subordinate CAs.

## Components

- [`offline-root/`](offline-root/README.md): air-gapped RHEL 10 KVM VM
  running a Dogtag root CA, built from the RHEL DVD ISO.