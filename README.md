# Authenticator filter by IP

*By please-open.it*


## Install in Keycloak

Just do 

```bash
mvn clean install -Drevision=26.8.4 -Djava.version=21
```

Both variables are required:

- `revision`: the Keycloak version to build against, also used as the version of the generated JAR. It must match the version of your Keycloak server. This code requires Keycloak 26.8.3 or later; for older versions, use the `26.7.0` tag.
- `java.version`: the target Java version.

Keep the `clean` goal: when only `revision` changes, Maven does not recompile the sources, so an incompatibility with the new Keycloak version would only show up at runtime.

Copy the generated JAR from the `deployments/` directory to the `providers/` directory of Keycloak. Restart Keycloak. You are done.

## Tests

```bash
mvn clean test -Drevision=26.8.4 -Djava.version=21
```

The tests also run during the build. They check the filtering done by `POIT-auth-IP-range`, `POIT-auth-IP-range-client` and `POIT-cond-auth-IP-range`, and that `POIT-auth-IP-range-client` implements the API of the Keycloak version given by `revision`.
