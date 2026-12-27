ssh-keysmith generate --name workstation --type ed25519 --passphrase
ssh-keysmith list
ssh-keysmith inspect --name workstation
ssh-keysmith fingerprint --file ~/.ssh/workstation.pub
ssh-keysmith validate --file ~/.ssh/workstation.pub
ssh-keysmith audit
ssh-keysmith delete --name workstation
