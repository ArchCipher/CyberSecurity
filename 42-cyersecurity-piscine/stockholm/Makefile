PUBLIC_KEY = .00101010.pky
PRIVATE_KEY = .00101010.eky

# generate RSA key pair in $HOME directory
key:
	./keygen.py

# encrypts files in $HOME/infection folder adding the ".ft" extension.
stockholm:
	./stockholm -e $(HOME)/$(PUBLIC_KEY)

# vaccine for stockholm (decrypts all encrypted files)
vaccine:
	./stockholm -r $(HOME)/$(PRIVATE_KEY)

help:
	./stockholm -h

.PHONY: key stockholm vaccine help
