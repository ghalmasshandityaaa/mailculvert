# 0008: A retired key version keeps only its audit subkey

**Status:** accepted

**Decision.** Each master key version has its own audit subkey, derived one-way. Retiring a version replaces its key file with one that holds only that subkey. Address hashes and token verifiers use a separate stable secret that rotation does not replace.

**Why.** Audit entries outlive most data. If they kept old master keys alive, a rotation could never finish, and an old key could still decrypt an old backup's data on the running host. Verifiers cannot be recomputed after a rotation, because the gateway does not keep the tokens.

**Cost.** Anyone who can read the key directory can still forge entries of a retired version, as before. The audit trail proves integrity against someone who has the database, not against someone who has the keys.
