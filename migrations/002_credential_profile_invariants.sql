ALTER TABLE users
    ADD CONSTRAINT users_argon2id_credential
        CHECK (password_hash IS NULL OR
            (length(password_hash) BETWEEN 40 AND 256 AND password_hash LIKE '$argon2id$v=19$%')),
    ADD CONSTRAINT users_profile_keys
        CHECK (NOT profile ?| ARRAY[
            'id', 'schemas', 'meta', 'userName', 'active', 'externalId', 'password', 'groups',
            'tenantId', 'tenantAdmin', 'platformAdmin',
            'https://github.com/Bpoe/scim-apiserver/scim/schemas/extension/tenant/1.0/User'
        ]);
