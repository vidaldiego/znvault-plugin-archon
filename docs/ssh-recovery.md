# Recuperación SSH humana con Archon

El Mac usa un catálogo preparado y la red de gestión para llegar al `sshd` del equipo. FIDO necesita el dispositivo del operador y su handle local. User-Sealed necesita además un Vault custodio con un dominio de fallo independiente. El firmante SSH-CA y la identidad de monitorización del worker quedan fuera de ambas rutas.

## Alta antes de la incidencia

1. Desde una sesión autenticada de Archon, guarda la respuesta de `GET /api/machines/<id>`. Verifica ID, sitio real o derivado, nombre, `managementAddress` y `sshPort` con el administrador. Elige el ID del equipo en el que termina SSH. Si hay nombres repetidos, usa `sitio/nombre` y registra todas las entradas que deban estar disponibles durante una caída. El catálogo corresponde a una instancia de Archon.
2. En la consola de confianza o en un canal administrativo cuya identidad ya esté verificada, comprueba los `HostKey` efectivos de `sshd`. Obtén la clave pública completa, por ejemplo `/etc/ssh/ssh_host_ed25519_key.pub`, y anota su huella con `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. Copia al Mac solo la clave pública. El registro interno de Archon puede proceder de TOFU, escaneo o alta manual. La API de máquinas aporta inventario y esta ceremonia aporta la confianza de host.
3. Usa una cuenta individual con los permisos mínimos requeridos para la recuperación. Desde la consola, comprueba la configuración efectiva con `sudo sshd -T -C user=alice,host=<nombre-del-mac>,addr=<IP-de-origen-del-mac>`. Para la cuenta de recuperación exige `authenticationmethods publickey`, `pubkeyauthentication yes`, `passwordauthentication no`, `kbdinteractiveauthentication no` y `permitemptypasswords no`. Comprueba qué `AuthorizedKeysFile`, `AuthorizedKeysCommand` y CA se aplican. Si cambias la configuración, ejecuta `sudo sshd -t` antes de recargarla desde la consola. Conserva abierta la vía administrativa durante la prueba.
4. Prepara la entrada local. Incluye `--target-vault` para User-Sealed.

```bash
znvault archon ssh-recovery prepare 42 \
  --archon https://archon.example.test --inventory machine-42.json \
  --account alice --host-key host.pub --verified-fingerprint 'SHA256:<huella-verificada>' \
  --target-vault https://vault-target.example.test
```

El catálogo privado está en `~/.znvault/archon/ssh-recovery/catalog.json` o debajo de `ZNVAULT_CONFIG_DIR` si se usa un perfil de laboratorio aislado. Preposiciona la misma información de confianza en las estaciones autorizadas y enrola por separado la credencial de cada titular o suplente. Si cambia un dato del destino, investiga por consola y vuelve a ejecutar `prepare --replace` con la huella verificada. La activación anterior queda pendiente de una nueva prueba para el destino actualizado.

### Llave física nominativa en macOS

Usa un cliente OpenSSH con FIDO2. El plugin selecciona el OpenSSH de Homebrew cuando está disponible en su ruta estándar. Para una instalación distinta usa `--ssh-client /ruta/absoluta/ssh`. En el Mac del laboratorio, `/usr/bin/ssh-keygen` de OpenSSH 10.3p1 devolvió `No FIDO SecurityKeyProvider specified`. No había un autenticador visible en `fido2-token -L`.

1. Con el autenticador conectado, usa `brew install openssh libfido2` si faltan. Comprueba `fido2-token -L` y `"$(brew --prefix openssh)/bin/ssh" -V`. Establece el PIN FIDO del dispositivo con su herramienta oficial. Genera un handle por operador. El PIN se introduce cuando lo solicita el dispositivo y la passphrase local del handle se deja vacía. El handle debe ser propiedad del operador y tener modo 0600. La clave privada permanece en el dispositivo.

   ```bash
   openssh="$(brew --prefix openssh)/bin"
   "$openssh/ssh-keygen" -t ed25519-sk -O verify-required -O application=ssh:archon-recovery \
     -f "$HOME/.ssh/archon-recovery-alice"
   znvault archon ssh-recovery enroll offsite/vault-sec --credential alice-fido --operator alice \
     --public-key "$HOME/.ssh/archon-recovery-alice.pub" --handle "$HOME/.ssh/archon-recovery-alice"
   ```

2. Desde la sesión administrativa, instala en la cuenta nominativa la línea pública emitida por `enroll` (empieza por `verify-required`). Mantén la presencia física y la verificación de usuario. Para ambas modalidades, conserva las demás líneas y el propietario de `authorized_keys`; usa permisos 0700 para el directorio y 0600 para el archivo si utilizas el archivo del usuario.
3. Desde una segunda terminal del Mac, define de nuevo `openssh="$(brew --prefix openssh)/bin"` y ejecuta `znvault archon ssh-recovery prove offsite/vault-sec --credential alice-fido --ssh-client "$openssh/ssh"`. Completa PIN y toque. Antes de dar la llave por operativa, abre una shell con `znvault archon ssh offsite/vault-sec --recovery --credential alice-fido --ssh-client "$openssh/ssh"` y ejecuta `id -un`.
4. Para la aceptación física pendiente, repite el paso 3 en un host de laboratorio con Archon, el firmante y los Vault inaccesibles desde el Mac, manteniendo el enrutamiento de gestión. Comprueba que el certificado ordinario se rechaza. Quita el dispositivo y repite `prove`, esperando fallo. Reconéctalo, retira la línea pública por consola y comprueba el rechazo con `revoke`. Conserva las huellas y los recibos de ambos resultados. Repite con el suplente si va a formar parte de la guardia.

Referencias del mecanismo [OpenSSH de Homebrew](https://formulae.brew.sh/formula/openssh) y [FIDO2 de Yubico](https://developers.yubico.com/SSH/Securing_SSH_with_FIDO2.html).

### Clave exportable en Vault custodio

Los ejemplos FIDO y User-Sealed son dos altas alternativas para Alice. Si Alice ya tiene una credencial activa en ese equipo, usa `rotate` para cambiarla. Usa un perfil de CLI con TLS verificado y con la sesión humana de la persona nominada desbloqueada. El secreto es de tipo `opaque`, subtipo `ssh_key`, protección `user-session` y grant directo para su usuario. Concede lectura de metadatos y valor solo en el alcance necesario. Para el alta, genera e importa el par en el entorno de custodia autorizado usando memoria o un volumen RAM para la clave sin passphrase. Entrega el JSON por el canal de entrada de la CLI. Guarda aparte la clave pública y el UUID. Conserva el secreto en modo User-Sealed durante todo su ciclo.

```bash
jq -n --rawfile privateKey "$ruta_ram/clave" --rawfile publicKey "$ruta_ram/clave.pub" \
  '{privateKey:$privateKey, publicKey:$publicKey}' |
  znvault --profile custodio secret create recovery/alice --type opaque --sub-type ssh_key \
    --protection user-session --grant-user "$usuario_id" --data-stdin

znvault archon ssh-recovery enroll offsite/vault-sec --credential alice-sealed --operator alice \
  --public-key alice-sealed.pub --custodian https://custodio.example.test --secret-id "$secreto_id"
znvault --profile custodio archon ssh-recovery prove offsite/vault-sec --credential alice-sealed
znvault --profile custodio archon ssh offsite/vault-sec --recovery --credential alice-sealed
```

Instala la línea de `enroll` por el canal administrativo antes de `prove`. Usa como `--operator` el nombre que devuelve Vault para la sesión. En recuperación, la clave va del cliente Vault a `ssh-add` por un pipe y se mantiene en un agente privado con caducidad de 120 segundos. El plugin cierra el agente al terminar. El catálogo y el recibo contienen datos públicos y referencias de custodia. Si falla el perfil, la red, TLS, el desbloqueo o el grant, conserva la causa y usa la vía de consola disponible.

## Comprobación, rotación y pérdida

- `znvault archon ssh-recovery probe offsite/vault-sec` comprueba la ruta y la clave pública desde la estación que lo ejecuta. Es apto para una comprobación programada de infraestructura con un catálogo de solo datos públicos. Archon conserva sus propias comprobaciones de infraestructura y su identidad actual. `status --json` separa `lastAutomatic` y `lastHumanAuthentication`. Esta última se actualiza con una prueba corta satisfactoria de `prove` o `rotate`. La shell interactiva deja su propio recibo al cerrar. Los recibos locales son evidencia operativa, sin firma central.
- Rotación planificada. Conserva la sesión administrativa. Enrola e instala la candidata y ejecuta `znvault archon ssh-recovery rotate offsite/vault-sec --from alice-old --to alice-new`, con el perfil custodio si corresponde. Una prueba fallida conserva la activa. Si la credencial anterior cubre varios equipos, prueba la sustituta en todos. Retira por huella la línea antigua en cada origen de autorización. Ejecuta `znvault archon ssh-recovery revoke alice-old --operator alice` y resuelve cada pendiente.
- Pérdida o sospecha de copia. Usa consola, suplente o administración legítima para retirar la autorización pública en cada equipo, incluida cualquier fuente central de claves o KRL aplicable. Ejecuta `revoke` con el nombre antiguo. Prueba la oferta de su clave pública sin necesitar la privada. Un equipo inaccesible, una clave de host cambiada o una respuesta inconcluyente quedan pendientes. Retira también el grant en el custodio cuando corresponda. Si se perdió un token, enrola otro con un par nuevo.
- La revocación afecta a autenticaciones nuevas. Revisa las sesiones existentes en el host, identifica cuáles pertenecen al incidente y termina solo esas sesiones por el procedimiento del equipo. Retirar un grant de Vault bloquea lecturas futuras. La retirada de la autorización en `sshd` bloquea el uso de copias ya obtenidas.

## Si falla la red o sshd

Accede mediante la consola del proveedor, del hipervisor o del equipo físico usando la identidad de consola aprobada. Recupera conectividad o `sshd` desde allí. Comprueba su configuración efectiva, valida con `sshd -t` y vuelve a comprobar la identidad de host antes de abrir acceso desde el Mac. La llave SSH autentica ante `sshd`. La contraseña de consola de root, el acceso al proveedor y cualquier contraseña requerida por `sudo` tienen su propia custodia y procedimiento.

## Repetir el laboratorio

Con Docker, OpenSSH, Node, CLI Vault 7.2.1 y un checkout local de Vault con sus dependencias instaladas:

```bash
npm ci
npm run build
npm test
ARCHON_RECOVERY_LAB_VAULT_SRC=/ruta/al/checkout/zn-vault node test/lab/ssh-recovery.mjs
```

El ensayo crea un `sshd`, PostgreSQL y un Vault custodio de prueba. Usa un perfil desechable y endpoints loopback. Las claves de prueba se generan en temporales privados y la autorización SSH se cambia dentro del host desechable. El escenario físico requiere los pasos con dispositivo descritos arriba.
