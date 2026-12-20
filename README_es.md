# NVIDIA Linux VBIOS Vix Loader

[English](README.md) | Español

Carga una VBIOS modificada para cada GPU NVIDIA al arrancar Linux, **en memoria**: nunca escribe en el chip
flash de la tarjeta. Parchea los módulos abiertos del kernel de NVIDIA para que el firmware GSP arranque con
tu VBIOS, los compila en una entrada de arranque aparte, los recompila automáticamente tras actualizaciones del kernel y
mantiene tu entrada normal como respaldo.

Funciona con los drivers NVIDIA 615.x (R615) y 620.x (probado en 620.70.06 y 620.85.02). Podría dejar de funcionar en un driver futuro si
NVIDIA decide cambiar o quitar el reemplazo, así que después de cada actualización del driver revisa
`nvbios system status` y un valor editado (por ejemplo los límites de potencia en `nvidia-smi -q -d POWER`).

**Driver 620.** El 620.70.06 tiene soporte desde el loader 0.1.5. El loader 0.1.4 rechazaba su código fuente, así
que una instalación de la 620 hecha con él funciona sin el reemplazo (ver
[Actualizaciones del kernel y del driver](#actualizaciones-del-kernel-y-del-driver) para saber qué arranca entonces).

Para recuperar el reemplazo, primero actualiza el loader instalado. No basta con actualizar el clon, porque la ventana
sigue usando la copia instalada hasta que `install` la reemplaza. Desde el clon actualizado, sigue
[Actualizar una instalación existente del loader](#actualizar-una-instalación-existente-del-loader) con `disable` en
lugar de `pre-install`, que se niega mientras una entrada normal sea la predeterminada:

```sh
sudo nvbios system disable
sudo nvbios system install --repository "$PWD"
sudo nvbios system post-install --source /ruta/a/open-gpu-kernel-modules-620.70.06
```

En lugar del último comando puedes abrir la ventana, elegir descargar el código fuente y presionar **Cargar**.
Reinicia al terminar. Los builds P2P siguen necesitando un árbol de código fuente P2P de la 620, pasado con
`--p2p-preferred`.

Gracias a **@pantsoftime** ([overclock.net](https://www.overclock.net)): este proyecto se basa en su parche
original `vbios_override`, y sin él nada de esto habría sido posible.

Para modificar la VBIOS, usa [NVIDIA VBIOS Vix Editor](https://github.com/Panchovix/nvidia-vbios-vix-editor).
Este repositorio solo la carga. En Windows, usa
[NVIDIA Windows VBIOS Vix Loader](https://github.com/Panchovix/nvidia-windows-vbios-vix-loader).

Este proyecto no está afiliado a NVIDIA ni cuenta con su respaldo. NVIDIA y GeForce son marcas registradas
de NVIDIA Corporation.

> **Advertencia.** Una VBIOS modificada puede subir potencia, frecuencias y voltajes más allá de los límites de
> diseño de la tarjeta. Puedes dañar el hardware. Guarda una copia de tu ROM original y úsalo bajo tu propio riesgo.

## Estado

| Plataforma | Estado |
| --- | --- |
| Fedora 43 y 44, GRUB/BLS, dracut, DNF5, módulos abiertos NVIDIA 615.x o 620.x (620.70.06, 620.85.02) instalados con el instalador `.run` | **Soportado**: usado en hardware real |
| Familia RHEL, Debian/Ubuntu, Arch/CachyOS/EndeavourOS, systemd-boot, UKI, Secure Boot (todos con el driver `.run`) | **Experimental**: usuarios reportan que funciona en Ubuntu, Kubuntu, Debian, CachyOS y Arch Linux; el mantenedor solo usa Fedora |
| Drivers NVIDIA de un gestor de paquetes (RPM Fusion, repositorios de NVIDIA, apt, pacman), módulos abiertos 615+ | **Experimental**: un usuario reporta que funciona en Ubuntu 26.04 con apt, con el código fuente registrado a mano; la descarga automática tras una actualización del driver solo tiene pruebas sintéticas |
| NixOS con módulos abiertos NVIDIA 615+, mediante el [módulo de NixOS](#nixos) en vez de `nvbios system` | **Experimental**: evaluado y compilado en un contenedor con nixos-unstable (620.73.04) y con NixOS 26.05 más `mkDriver`; todavía sin arrancar en hardware |
| rpm-ostree, módulos de kernel propietarios de NVIDIA, drivers anteriores a 615 | No soportado |

Tras una actualización del driver con un gestor de paquetes, el loader descarga una vez el tag correspondiente de
github.com/NVIDIA/open-gpu-kernel-modules, lo compara con la copia del código de la distribución cuando reconoce el
formato del paquete y recompila. Los repositorios de NVIDIA y Arch instalan el árbol completo, que se compara entero.
RPM Fusion y Ubuntu instalan solo kernel-open, así que los Makefile de nivel superior y `src/` del tag se confían solo
por el TLS de GitHub (`cross_check: kernel-open-only` en `nvbios system status`).
Sin red, con un perfil P2P o ante cualquier diferencia, aparta sus módulos y selecciona la entrada normal más nueva
cuyo módulo NVIDIA propio (de la distribución) se compiló para la nueva versión y cuya imagen de arranque no carga otra
versión de NVIDIA; arranca sin override. Si no hay ninguna, la entrada anterior sigue como predeterminada.
`nvbios system status` muestra el comando post-install.
`--no-auto-source` (en `prepare`) desactiva la descarga.

Probado funcionando en: RTX PRO 6000 Blackwell Max-Q, RTX PRO 6000 Blackwell Workstation Edition, GeForce RTX
5090, 5080, 5070 Ti, 5070, 5060 Ti y RTX 2000 Ada. Funciona en GPUs Turing, Ampere, Ada y Blackwell, tanto de
escritorio como laptops (GPUs Ada de laptop: ver abajo).

El firmware GSP de Ada carga como máximo 512 KiB, contados desde la imagen legacy del payload, así que los payloads
de Ada hay que reubicarlos con Vix Editor:

- RTX 2000 Ada (probada): `nvbios normalize editada.rom gpu0.bin --representation ada-relocated-v1` (0.1.5 o superior).
- Otras GPUs Ada de escritorio y workstation, con
  `--representation ada-relocated-v2` (0.1.6 o superior). Funciona offline con imágenes de RTX 4090, 4080 (SUPER),
  4070 Ti SUPER, 4070 (SUPER), 4060 Ti, 4060 y RTX 6000/5000/4500/4000 Ada; lo que no verifica se rechaza.
- GPUs Ada de laptop (GeForce y RTX Ada), con `--representation ada-relocated-v2` (0.1.52 o superior): las
  tablas que pasan el límite van al espacio libre del firmware FWSEC_DBG. Experimental: una RTX 4070 Laptop GPU cargó
  un payload así con otra herramienta de override, y este loader todavía no ha cargado uno.

Ampere GA102–GA107 tiene el mismo **límite conocido de 512 KiB del GSP**, contado
desde la imagen legacy seleccionada hasta el final del payload. El loader rechaza
las imágenes demasiado grandes durante la preparación e inscripción, evitando
que el firmware vuelva silenciosamente a la VBIOS de fábrica. Una ROM Ampere
normalizada sin más supera ese límite. Usa
`nvbios normalize editada.rom gpu0.bin --representation ampere-relocated-v1` (Vix Editor 0.1.9
o posterior)
quita la imagen UEFI y los bytes posteriores a la última imagen de datos, con lo que
quedan entre unos 443 y 506 KiB desde la imagen legacy en las imágenes examinadas (el
archivo conserva un prefijo de ~37 KiB que no se envía); lo que no verifica se rechaza.
GA100 usa otro firmware y queda fuera
de esta auditoría de capacidad.

**Turing (TU102, TU104, TU106, TU116, TU117).** El módulo
parcheado acepta estos chips, y su firmware GSP (`gsp_tu10x.bin`) tiene el mismo receptor de override y el
mismo límite de 512 KiB (calculado por análisis estático de 615.78.08). Un payload Turing de un
solo banco envía 250-355 KB desde la imagen legacy (el archivo conserva un prefijo de hasta ~162 KiB que no se
envía) y no necesita reubicación: `nvbios normalize editada.rom gpu0.bin`. Vix Editor 0.1.18 o
posterior también guarda `<nombre>-loader-e0end.bin` (`--representation turing-e0-end-v1`), una variante para probar
cuando el primer archivo se carga pero el cambio no se aplica. Si el GSP rechaza una imagen, la tarjeta usa
su VBIOS de fábrica. Si un cambio no se aplica, la [guía para probar Turing](https://github.com/Panchovix/nvidia-vbios-vix-editor/blob/main/docs/turing_es.md) muestra cómo revisarlo: carga primero tu ROM
sin modificar, luego un cambio de límite de potencia, y compara `nvidia-smi -q -d POWER` antes y después y la
línea `vbios_override` de `journalctl -k -b`.

## Varias GPUs

Selecciona **de 1 a 32 GPUs**, repitiendo `--device INDICE PAYLOAD` para cada una.
Durante la preparación, los índices se resuelven a UUID y dirección PCI; las
asignaciones y los hashes completos se verifican individualmente. La configuración
queda dentro del initramfs, sin añadir cada GPU a la línea de comandos del kernel.

El módulo parcheado admite **4094 bytes por parámetro de registro**. Una configuración
típica de 17 GPUs ocupa 1733 bytes para los nombres de firmware; con 32 GPUs, 3263
bytes. Los ajustes de registro adicionales conservados cuentan dentro del mismo
límite. Si se excede, se rechaza la configuración antes de publicarla. Es necesario
recompilar mediante el loader actualizado: el módulo antiguo, limitado a 1024
bytes, no admite los valores ampliados. Hay pruebas offline para más de ocho GPUs;
todavía no se ha verificado un arranque real con 17 o 32 GPUs.

## NixOS

`nvbios system` y la ventana rechazan NixOS. Sus entradas de arranque, initramfs, hooks y units son lo que NixOS ya
genera en cada `nixos-rebuild`, así que en NixOS usa el módulo de `packaging/nixos` y sáltate el resto de esta
guía. El módulo compila los módulos abiertos de NVIDIA con el parche del override (el mismo patcher que usa
`nvbios system`), instala cada payload como firmware y configura las opciones del driver. NixOS recompila los
módulos tras actualizar el kernel o el driver, y la generación anterior queda en el menú de arranque como respaldo.
Un driver que el patcher no reconoce hace fallar el build en vez de arrancar sin el override.

Necesita NVIDIA 615 o más nuevo con `hardware.nvidia.open = true`. nixos-unstable trae 620.73.04 como
`nvidiaPackages.stable` y 615.78.08 como `new_feature`. NixOS 26.05 solo trae 595, cuyo firmware GSP no tiene
override (ver el final de esta sección).

Con flakes, agrega el input y el módulo:

```nix
inputs.vix-loader.url = "github:Panchovix/nvidia-linux-vbios-vix-loader";
# en nixpkgs.lib.nixosSystem { modules = [ ... ]; }
vix-loader.nixosModules.default
```

Sin flakes, impórtalo en `configuration.nix` (cambia `main` por un commit para fijarlo):

```nix
imports = [
  "${builtins.fetchTarball "https://github.com/Panchovix/nvidia-linux-vbios-vix-loader/archive/main.tar.gz"}/packaging/nixos/module.nix"
];
```

Luego configura una entrada por GPU:

```nix
hardware.nvidia.open = true;
services.xserver.videoDrivers = [ "nvidia" ];
hardware.nvidiaVbiosOverride = {
  enable = true;
  # driverPackage = config.boot.kernelPackages.nvidiaPackages.latest;
  devices = [
    { pci = "0000:01:00.0"; payload = ./gpu0.bin; size = 1961983; }
  ];
};
```

- `pci`: la dirección que muestra `lspci -D -d 10de:` o `nvidia-smi --query-gpu=pci.bus_id --format=csv`.
- `payload`: el `<nombre>-loader.bin` que Vix Editor guarda junto a una copia editada, o la salida de
  `nvbios normalize`. Ampere y Ada necesitan los payloads reubicados descritos más arriba. En un flake el archivo
  debe estar en git.
- `size`: `stat -c %s gpu0.bin`. El build revisa cada payload con las mismas reglas que `nvbios system prepare`
  (una sola imagen legacy, checksum, el límite GSP de 512 KiB de Turing, Ampere y Ada) e indica el tamaño correcto
  si no coincide. Al arrancar, el driver verifica que el payload sea de la GPU en esa dirección.
- El módulo define `hardware.nvidia.package`. Elige el driver con `hardware.nvidia.branch` o `driverPackage` y
  quita `hardware.nvidia.package` de tu configuración. Los parches que ya tenga su `open` se mantienen, así que un
  build P2P va en `driverPackage`:

  ```nix
  hardware.nvidiaVbiosOverride.driverPackage = let base = config.boot.kernelPackages.nvidiaPackages.stable; in
    base // { open = base.open.overrideAttrs (old: { patches = (old.patches or [ ]) ++ [ ./p2p.patch ]; }); };
  ```

Aplícalo con `sudo nixos-rebuild boot` y reinicia. `journalctl -k -b | grep vbios_override` muestra una línea
`selected` por GPU, y los valores editados aparecen en `nvidia-smi -q -d POWER`. Si el equipo o una GPU se porta
mal, arranca la generación anterior desde el menú y pon `enable = false`. Para cambiar un payload, reemplaza el
archivo y vuelve a compilar.

En NixOS 26.05, compila un driver 615+ con `mkDriver`, usando los hashes de
`pkgs/os-specific/linux/nvidia-x11/default.nix` de nixos-unstable:

```nix
hardware.nvidiaVbiosOverride.driverPackage = config.boot.kernelPackages.nvidiaPackages.mkDriver {
  version = "620.73.04";
  sha256_64bit = "sha256-tfLi1dqENbMlOTBAFbib9+si/grsjNaQW3puip+bjxs=";
  sha256_aarch64 = "sha256-45QZFS3Hs9hN4tKRrfmripADVpZQqksB7pAEZaS+XkA=";
  openSha256 = "sha256-+GPU2bXC/QWZTt0eH3dTvI0bMAta1GCdU2WFI4E4LWE=";
  settingsSha256 = "sha256-Wrv0F7Eo9X/0Xv5DclI9aIe3FcRtbu9okQJuWBjL8es=";
  persistencedSha256 = "sha256-QOndl1q7veD5aB6AfEe0/K2QHR8+ftLsei/aQrUCN3Q=";
};
```

## Qué necesitas

- Un driver NVIDIA 615.x (R615) o 620.x (620.70.06, 620.85.02) funcionando con los módulos **abiertos**; `nvidia-smi` debe listar tus GPUs.
- El código fuente sin parchear de los módulos abiertos para la versión instalada **exacta**, por ejemplo:
  `git clone --depth 1 --branch 620.85.02 https://github.com/NVIDIA/open-gpu-kernel-modules`
- Python 3.11 o superior, los headers del kernel en uso (`kernel-devel` en Fedora), `make`, `dracut`,
  `grub2-editenv` y `mokutil` (`mokutil` es obligatorio incluso con Secure Boot desactivado, por ejemplo en instalaciones
  mínimas de Arch Linux, para poder comprobar el estado de Secure Boot). Los kernels compilados con Clang/LLD/LTO (como
  CachyOS) también requieren `clang` y `lld` (detectados automáticamente desde la configuración del kernel, igual que
  DKMS). Con DNF5, también `libdnf5-plugin-actions`. Para las correcciones de compilación del DKMS de una distribución
  (paso 4 de Instalación), también GNU `patch`, que Ubuntu instala junto con `dkms`.
- GRUB con `GRUB_DEFAULT=saved` y `GRUB_ENABLE_BLSCFG=true` (lo normal en Fedora). En otros sistemas con GRUB
  (Ubuntu, Debian), pon `GRUB_DEFAULT=saved` en `/etc/default/grub` y ejecuta `sudo update-grub`. Se admiten
  disposiciones con subvolúmenes Btrfs (como `/@/boot/...` o `/@boot/...` en Arch y CachyOS). Deja la entrada
  guardada sin definir o defínela por su id, nunca por su posición en el menú: después de `sudo grub-set-default 0`,
  `reconcile` se detiene con `foreign or unrelated boot default preserved`. El id que corresponde es el de la entrada
  normal que `prepare` guarda como `fallback_entry` en el perfil (en Ubuntu, `gnulinux-simple-` seguido del UUID del
  sistema de archivos raíz).
- Secure Boot desactivado, o tu propia clave para firmar módulos: pasa `--signing-key` y `--signing-certificate` a `prepare`.
  Donde el kernel exige módulos firmados con Secure Boot (Fedora, RHEL, Ubuntu y Debian bloquean el kernel cuando
  Secure Boot está activado), esa clave debe estar inscrita como MOK (`mokutil --import`). Con Secure Boot usando tus
  propias claves de firmware (por ejemplo sbctl) y sin shim/MOK, el kernel no confía en esas claves para los módulos,
  así que solo funciona si el kernel no exige firmas de módulos, que es lo predeterminado en Arch (sin
  `CONFIG_MODULE_SIG_FORCE` ni bloqueo por Secure Boot, sin `module.sig_enforce=1` ni `lockdown=` en las opciones).
  En ese caso la clave para firmar módulos es opcional y no necesita MOK. La UKI se sigue firmando con la clave de tu
  db de firmware (`--uki-key`, `--uki-certificate`).
- Espacio en la partición de arranque. El loader conserva `retain_boot_generations` generaciones (3 por defecto) y
  borra las más antiguas solo después de que arrancas con la nueva, así que la partición necesita espacio para esas
  generaciones más la que se está compilando, además de los archivos propios de la distribución. En una ESP pequeña,
  pon `"retain_boot_generations": 2` en `profile.json` antes de `enroll`. Por generación: GRUB pone en `/boot` una copia del kernel, el microcódigo y el initramfs del override; systemd-boot pone
  lo mismo más su entrada en la ESP (o XBOOTLDR); UKI pone solo el `.efi` en la ESP (con el kernel, el microcódigo y el
  initramfs del override adentro) y guarda las copias en `/var/lib/nvidia-vbios`; Fedora pone el initramfs del
  override y su entrada en `/boot`. El initramfs del override pesa más o menos lo mismo que tu initramfs normal más
  los módulos NVIDIA, el firmware GSP y los payloads (unos 100-150 MB, menos si tu initramfs normal ya trae el driver
  NVIDIA), así que una generación UKI ocupa aproximadamente la UKI de tu distribución más eso: revísalo con
  `ls -l /boot/EFI/Linux` (o `/boot/initramfs-*` y `/boot/vmlinuz-*`) y `df -h /boot`. `reconcile` revisa el espacio
  libre antes de compilar y, si falta, indica el punto de montaje.
- Un **payload** de VBIOS por GPU: una imagen de una sola cadena para esa tarjeta exacta. Los volcados de ROM
  completos con dos bancos se rechazan. Con la herramienta de línea de comandos de Vix Editor:
  `./nvbios-<versión>-linux-x86_64 normalize editada.rom gpu0.bin`.
  Para Ada y Ampere, agrega el `--representation` indicado más arriba (`ada-relocated-v1`, `ada-relocated-v2` o
  `ampere-relocated-v1`); sin él, el payload supera el límite de 512 KiB del GSP y se rechaza. Turing no lo
  necesita.

## Ventana

En Fedora y la familia RHEL el loader también tiene una ventana, como alternativa a los pasos de
[Instalación](#instalación). Necesita GTK 4.10 o más nuevo y PyGObject (`sudo dnf install python3-gobject gtk4`).

```sh
./vbios-loader-gui
```

Ábrela desde un clon, **sin** `sudo`. Muestra el driver, el kernel, Secure Boot y el arranque que detectó, y una
fila por GPU. Para cada GPU elige **Archivo nuevo** (el `.rom` o el `<nombre>-loader.bin` que guardó el editor; se
revisa apenas lo eliges), **Mantener el archivo actual** o **VBIOS propia (sin override)**. Elige de dónde sale el código de NVIDIA (la copia
guardada en la última carga, una descarga de la versión instalada o una carpeta; marca las fuentes P2P) y pulsa
**Cargar**. Pide tu contraseña una vez y ejecuta `nvbios system setup`, que hace los pasos 2-4 de abajo, con el
progreso en vivo. Luego reinicia; tu entrada de arranque normal sigue en el menú y nunca carga el override.
**Quitar override** ejecuta `nvbios system disable`. Menú > **Detalles** muestra `nvbios system status`.

Probada en Fedora 43 con ocho GPUs: dos archivos nuevos (una RTX PRO 4000 Blackwell SFF y una RTX 2000 Ada,
ambas subidas a un límite de 106 W) y seis mantenidos; después del reinicio las dos mostraron el límite nuevo.

La ventana no arranca como root. Sin un agente gráfico de contraseñas (por ejemplo por SSH) muestra el comando
`sudo`. Secure Boot con tu propia clave de firma, otras distribuciones y las actualizaciones del driver con el
instalador `.run` siguen usando los pasos de línea de comandos.

## Instalación

Ejecuta esto desde un clon de este repositorio.

1. Lista las GPUs. Anota el índice de cada una (el mismo de `nvidia-smi`) y asócialo a su propio payload.

   ```sh
   sudo ./nvbios system devices
   ```

2. Prepara un perfil, con un `--device` por GPU (`--userspace manual` para el driver instalado con `.run`; `rpm`,
   `deb` o `pacman` para un driver de gestor de paquetes). Este paso solo escribe el directorio de salida.

   ```sh
   sudo ./nvbios system prepare \
     --device 0 /ruta/a/gpu0.bin \
     --device 1 /ruta/a/gpu1.bin \
     --driver-source /ruta/a/open-gpu-kernel-modules \
     --userspace manual --output "$PWD/gpu-profile"
   ```

   También puedes elegir una GPU por UUID o dirección PCI (`--device 0000:03:00.0 ...`). Las compilaciones usan
   tantos trabajos en paralelo como CPUs haya, hasta 8; `--jobs N` lo cambia.

3. Instala la herramienta e inscribe el perfil. `--dry-run` muestra qué cambiaría.

   ```sh
   sudo ./nvbios system install --repository "$PWD"
   sudo /usr/local/bin/nvbios system enroll --profile "$PWD/gpu-profile/profile.json"
   ```

4. Compila los módulos y la entrada de arranque, que queda como predeterminada, y activa las recompilaciones
   automáticas tras actualizaciones. La compilación tarda unos minutos.

   ```sh
   sudo /usr/local/bin/nvbios system reconcile --kernel "$(uname -r)"
   sudo /usr/local/bin/nvbios system enable --kernel "$(uname -r)"
   sudo /usr/local/bin/nvbios system status
   ```

   Ubuntu corrige algunos errores de compilación de NVIDIA con sus propios kernels en su paquete DKMS, no en el
   código fuente: son las entradas `PATCH[n]` de `/usr/src/nvidia-VERSIÓN/dkms.conf` (por ejemplo, las correcciones
   que necesitan sus kernels 7.0). Vienen en `nvidia-dkms-VERSIÓN-open`, que instala `nvidia-driver-VERSIÓN-open`;
   `nvidia-headless-no-dkms-VERSIÓN-open` no trae `dkms.conf`, así que instala también `nvidia-dkms-VERSIÓN-open`.
   `reconcile` aplica las que DKMS aplicaría para el kernel que compila, en el mismo orden y antes del parche del
   override, y vuelve a compilar un kernel cuando una nueva revisión del paquete las cambia. Un `--driver-source` que
   entregaste también las recibe, y un parche que ya está en él se detecta y se deja como está.

   Las configuraciones locales del módulo DKMS `nvidia` se leen después de la del paquete, en este orden:
   `/etc/dkms/nvidia.conf`, `nvidia-VERSIÓN.conf`, `nvidia-VERSIÓN-KERNEL.conf` y
   `nvidia-VERSIÓN-KERNEL-ARQUITECTURA.conf` en el mismo directorio. Las asignaciones posteriores reemplazan las
   anteriores. Los parches de `/etc/dkms/nvidia/patches/` tienen prioridad sobre los del paquete.

   La configuración solo se lee, nunca se ejecuta. Se admiten directivas literales `PATCH`, `PATCH_MATCH` y
   `PRE_BUILD`; si la preparación necesita evaluar código de shell arbitrario, la compilación se detiene y explica
   el motivo. `reconcile --dry-run` muestra los insumos elegidos sin ejecutar scripts. Cada parche debe aplicarse
   como lo aplica DKMS (exactamente o con el fuzz por defecto de GNU patch) y conservar los archivos que lee el
   parche del override.

   El script ejecutable `PRE_BUILD` seleccionado corre después de los parches de la distro y antes del override,
   con los privilegios de la compilación, un timeout de 120 segundos y salida en el log. Usa copias desechables:
   los scripts del paquete trabajan en la copia de las fuentes DKMS; los de `/etc/dkms/nvidia/`, en una copia de su
   directorio de apoyo. Esto no es un sandbox de seguridad: los scripts deben ser de confianza y sus rutas absolutas
   no se redirigen. Los helpers adicionales de las fuentes deben existir en el código del driver seleccionado. Solo
   se admiten argumentos literales y sustituciones de `kernelver`, `arch` y `kernel_source_dir`. Un fallo del script
   o un cambio de los archivos que usa el parche del override impide publicar. Los cambios de configuración, parches
   o scripts invalidan la compilación guardada y se comprueban nuevamente después de compilar.

   Sin un `dkms.conf` del paquete, como con el driver `.run`, nada cambia. `sudo nvbios system status` muestra la
   preparación en `distribution_patches` (si falló, también en `last_attempt`); el estado del kernel guarda los
   hashes y un fallo de PRE_BUILD identifica su log. Estas rutas tienen pruebas sintéticas, no una actualización
   probada en hardware. Otros nombres de módulos DKMS y la configuración dinámica quedan fuera de este adaptador.

5. Reinicia. Tu entrada normal sigue en el menú de arranque. Tras reiniciar, `sudo nvbios system status`
   compara el módulo y los parámetros cargados con los preparados.

## Actualizar una instalación existente del loader

Después de actualizar este checkout, reemplaza el runtime instalado y recompila
para el kernel en ejecución usando las fuentes del driver NVIDIA **actualmente
instalado**:

```sh
sudo nvbios system pre-install
sudo nvbios system install --repository "$PWD"
sudo nvbios system post-install --source /ruta/a/las/fuentes-actuales
```

Conserva `--p2p-preferred` en `post-install` si tu perfil existente exige fuentes
P2P. Esta secuencia actualiza el loader y prepara una imagen de arranque nueva;
no reinstala las bibliotecas NVIDIA ni recarga los módulos activos. Espera a que
termine `post-install` y luego reinicia. Descargar el repositorio por sí solo no
amplía el límite del runtime o módulo que ya tenías instalado.

## Actualizaciones del kernel y del driver

**Espera al kernel de destino antes de reiniciar.** DNF4 y DNF5 ahora encolan la compilación y
terminan sin esperar a akmods, al igual que APT y pacman. Que termine la transacción de paquetes
no confirma que haya terminado la compilación. Después de la transacción, ejecuta en orden estos
comandos. Reemplaza `KERNEL_RELEASE` por la versión completa que quieres arrancar (ver `/usr/lib/modules/`).

```sh
sudo systemctl start nvidia-vbios-reconcile.service
sudo nvbios system status --kernel KERNEL_RELEASE
```

Continúa solo si la comprobación termina con código 0, `ready: true` y la entrada esperada en
`entry` y `selected_entry`. Es una comprobación en disco sin consultas a las GPU. Una compilación
pendiente o fallida, otra entrada seleccionada o un arranque único pendiente dan un código distinto
de cero. Revisa `last_attempt`, `pending` y `journalctl -u nvidia-vbios-reconcile.service`. Sin
`--kernel`, el estado corresponde al kernel en uso, que puede seguir listo aunque falle el nuevo.

Al reutilizar una compilación, el loader regenera índices privados antiguos de depmod (0600) sin
recompilar el driver. Conserva los permisos de los directorios existentes. Si `module_access_warnings`
indica un directorio `updates/` privado, revisa su propietario, ACL y política local antes de autorizar el
acceso a ese directorio. Después comprueba sin sudo que `modinfo -k KERNEL_RELEASE -n nvidia` señale el
módulo de `updates/vbios-override/`. Evita cambios recursivos de permisos. Gracias a Mabdelhafiz18 por
las correcciones de DNF, depmod, MOK y la cola en el [PR #14](https://github.com/Panchovix/nvidia-linux-vbios-vix-loader/pull/14).

- **Kernel**: automático. El hook de paquetes y un temporizador de reintento recompilan los módulos y la
  entrada de arranque para el kernel nuevo, con las correcciones de compilación del DKMS de la distribución para ese
  kernel (ver el paso 4 de Instalación). Si una compilación falla, el temporizador solo la repite después de 24 horas,
  salvo que el hook de paquetes vuelva a correr o cambien el kernel, el driver, el código fuente, el perfil o el
  loader. `sudo nvbios system reconcile` la intenta de inmediato.
- **`grub2-mkconfig` de Fedora** reescribe la línea de comandos del kernel de todas las entradas de arranque,
  incluidas las del override, cuando una instalación de kernel llega después de una actualización de TuneD o de un
  cambio en `/etc/default/grub` (pasa al actualizar Fedora de versión). Desde la 0.1.9 el loader acepta esa
  reescritura y mantiene el override como predeterminado, así que actualiza el loader antes de actualizar Fedora. Con
  la 0.1.8 o anterior el kernel nuevo podía arrancar sin el driver NVIDIA (`VBIOS_BLOCKED: last ready boot artifact
  changed`). Para recuperarlo, elige en el menú de arranque la entrada "VBIOS override" del kernel anterior, ejecuta
  `sudo nvbios system disable`, actualiza este checkout e instálalo con
  `sudo ./nvbios system install --repository "$PWD"`, y sigue "Si ya ejecutaste `disable`" en
  [Agregar una GPU a una instalación existente](#agregar-una-gpu-a-una-instalación-existente) con los mismos
  archivos. Después `sudo nvbios system reconcile` compila el kernel nuevo; compruébalo con
  `sudo nvbios system status --kernel KERNEL_RELEASE` antes de reiniciar.
- **Secure Boot con sbctl o sbsign** (Arch, CachyOS y otras): sus hooks firman las imágenes del kernel en el mismo
  archivo, tanto `/boot/vmlinuz-<pkgbase>` como las copias que el loader publica en `nvidia-vbios/`. Desde la 0.1.10
  el loader compara las imágenes del kernel sin su firma (la tabla de certificados, su entrada en la cabecera y el
  checksum de la cabecera), así que volver a firmarlas ya no detiene una actualización de kernel con
  `VBIOS_BLOCKED: rolling kernel image does not match the requested installed kernel` o
  `last ready boot artifact changed`. Una copia que publicó la 0.1.9 o anterior, que solo guardó su hash, se acepta
  si al quitarle la firma quedan exactamente los bytes registrados. Cualquier otro cambio en una imagen del kernel la
  sigue deteniendo. Aporte de Blank517.
- **Driver** (instalación `.run`): ejecuta `sudo nvbios system pre-install` antes de quitar el driver anterior,
  instala el nuevo y registra el código fuente sin parchear de la nueva versión:

  ```sh
  sudo nvbios system post-install --source /ruta/a/open-gpu-kernel-modules-NUEVO
  ```

  Compila y selecciona la nueva entrada de arranque y reanuda las actualizaciones automáticas. Reinicia al terminar.

  Ejecuta `post-install` **antes de reiniciar**. Mientras tanto, los módulos compilados para el driver anterior tienen
  prioridad en todas las entradas de arranque, incluida la normal, y el driver NVIDIA no arrancará. Si ya
  reiniciaste, ejecuta `post-install` desde ese arranque; funciona aunque `nvidia-smi` falle.
- **Driver** (gestor de paquetes, experimental): el servicio descarga el código fuente correspondiente,
  aplica los parches de la distribución y recompila después de la transacción (ver Estado). Comprueba el
  kernel de destino como se indica arriba antes de reiniciar. Si no pudo
  recompilar, queda como predeterminada una entrada normal con el módulo nuevo de la distribución (o la anterior, si
  no hay ninguna) y `status` muestra el comando `post-install`.

## Agregar una GPU a una instalación existente

`enroll` reemplaza el perfil completo, así que prepara uno nuevo con todas las GPUs: las que ya tienen override, con
los mismos payloads, y la nueva. Los payloads inscritos se guardan en `/var/lib/nvidia-vbios/roms/`, y
`/etc/nvidia-vbios/lifecycle.json` indica el archivo de cada GPU (por `bdf`) como `payload_path`. Primero vuelve a
listar las GPUs (`sudo ./nvbios system devices`): los índices pueden cambiar al agregar una GPU, así que elige cada
GPU por su dirección PCI (`--device 0000:03:00.0 ARCHIVO`). En Fedora y la familia RHEL la ventana lo hace todo:
**Mantener el archivo actual** para las GPUs que ya cargaste, **Archivo nuevo** para la nueva y luego **Cargar**.

En la línea de comandos, `enroll` necesita las recompilaciones automáticas desactivadas. Desactívalas con
`pre-install` y no con `disable`: las detiene igual, pero deja como predeterminada la entrada del override actual, que
es lo que necesita `reconcile`.

1. `prepare` con todas las GPUs y un `--output` nuevo (paso 2 de Instalación). No cambia nada en el sistema.
2. `sudo nvbios system pre-install` y luego `sudo nvbios system enroll --profile SALIDA-NUEVA/profile.json`. El
   comando `post-install` que muestra `pre-install` es para actualizaciones del driver; aquí no hace falta.
3. `sudo nvbios system reconcile --kernel "$(uname -r)"` y `sudo nvbios system enable --kernel "$(uname -r)"`. La
   nueva entrada del override queda como predeterminada. Reinicia.

Si ya ejecutaste `disable`, las recompilaciones automáticas están desactivadas y la predeterminada es la entrada
normal. En el paso 2 omite `pre-install` (se detiene con `select the existing READY default ...`) y ejecuta solo
`enroll`. En el paso 3 agrega `--select-default` a `reconcile`, con cualquier configuración de arranque:
`sudo nvbios system reconcile --kernel "$(uname -r)" --select-default` y luego
`sudo nvbios system enable --kernel "$(uname -r)"`. Sin esa opción, `reconcile` respeta la entrada normal como una
elección tuya y se detiene con `... default preserved`. La nueva entrada del override queda como predeterminada.
Reinicia.

`--select-default` solo reemplaza la entrada normal que `disable` restauró, aunque después una actualización haya
regenerado su initramfs. Con otra predeterminada, o con un arranque único todavía pendiente (primero reinicia una
vez), se detiene sin cambiar nada. Después de una actualización del kernel, esa entrada puede iniciar el kernel nuevo
(la primera entrada de GRUB en Ubuntu y Debian, o una entrada o UKI de Arch que el paquete del kernel reescribe): en
ese caso primero reinicia, para que `uname -r` sea ese kernel; el error indica qué kernel usar. Un runtime instalado
anterior a esta versión rechaza la opción (`only reviewed for Fedora BLS entries` fuera de Fedora) o no la conoce
(`unrecognized arguments`): primero actualízalo desde este checkout con
`sudo nvbios system install --repository "$PWD"`.

## Workaround de pantalla negra de las RTX 50

En algunas placas RTX 50 (GB202 a GB207, según una lista que trae el driver) NVIDIA baja 50 mV el límite de voltaje
MSVDD como workaround para pantallas negras. El loader permite configurarlo por GPU. `off` desactiva el workaround,
`on` lo aplica incluso en placas fuera de la lista de NVIDIA y `default` vuelve al comportamiento de NVIDIA.

```sh
sudo nvbios system black-screen-fix show
sudo nvbios system black-screen-fix set --device 0000:03:00.0 off
sudo nvbios system black-screen-fix set --device 0000:03:00.0 default
```

`show` lista las GPUs que cambiaste. Funciona con GPUs RTX 50 inscritas (`enroll`) y con las recompilaciones
automáticas activadas, elegidas por PCI (`sudo nvbios system devices` las lista), y `--dry-run` muestra el cambio sin
hacerlo. No se envía nada a la GPU en el momento. El servicio de recompilación arma una nueva imagen de arranque y el
ajuste se aplica en el siguiente arranque. Las versiones instaladas anteriores no tienen el comando, así que primero
actualiza el loader instalado (ver [Actualizar una instalación existente del
loader](#actualizar-una-instalación-existente-del-loader)).

Probado en una RTX 5090, 5080 y 5070 Ti, donde con `off` el offset del límite MSVDD marca 0 mV en vez de -50 mV.
Es el workaround del propio NVIDIA, así que desactivarlo podría traer de vuelta en tu tarjeta las pantallas negras
que busca evitar. Cambiarlo es decisión tuya. Si la pantalla se pone negra después de desactivarlo, vuelve a
`default`.

## Si algo sale mal

Con el proveedor de driver `pacman`, si falla la recompilación tras una actualización rolling, también se comprueba
que el kernel READY anterior conserve sus módulos del sistema. Guardar su kernel e initramfs privados no conserva
los módulos que eliminó el gestor de paquetes. Si ese árbol falta o está incompleto, se selecciona la entrada normal
del kernel nuevo solo después de verificar su inventario de módulos, driver NVIDIA compatible e imagen de arranque.
El estado indica `fallback` con `VBIOS_BLOCKED`: falló la compilación del override y el próximo arranque usa la entrada
normal. No afirma que las GPU actualmente cargadas hayan cambiado. Una recompilación posterior exitosa vuelve a
seleccionar el override. Se respetan las selecciones ajenas, los arranques únicos pendientes, los rechazos de
`--select-default` y los rollbacks fallidos. Si no se puede validar una entrada normal, la predeterminada queda igual
y se explica el fallo; sigue siendo útil tener un kernel alternativo instalado. Esta recuperación solo tiene pruebas
sintéticas y detecta módulos indexados ausentes, no cualquier corrupción posible del sistema.

- Elige tu entrada **normal** en el menú de arranque (pulsa Esc o mantén Shift mientras el equipo arranca); no
  carga ningún override. Igual usa los módulos que compiló esta herramienta, así que no sirve tras una
  actualización del driver sin `post-install` (ver arriba).
- `sudo nvbios system disable` detiene las recompilaciones automáticas y vuelve a dejar la entrada normal como
  predeterminada.
- Para quitar el loader por completo, ver [Desinstalar](#desinstalar).
- Si `nvidia-smi` deja de mostrar una GPU después de arrancar con un override, lo más probable es que el driver
  NVIDIA no haya podido usar el override de esa GPU (`sudo dmesg | grep NVRM` muestra el error). Entonces el loader
  se niega a cargar ("El driver NVIDIA no inicializó la GPU ..." en la ventana). Reinicia y elige la entrada
  **normal** (sin "VBIOS override" en el nombre). Luego elige otro archivo o **VBIOS propia (sin override)** para esa
  GPU y pulsa **Cargar**. **Quitar override** y reiniciar también sirve.
- `sudo nvbios system rollback ID_TRANSACCION` deshace un paso de install, enroll o enable; esos comandos
  muestran el ID.

## Desinstalar

Ejecuta el comando desde un clon actualizado de este repositorio: un `/usr/local/bin/nvbios` instalado lo tiene solo
si se instaló desde esta versión o una posterior.

```sh
sudo ./nvbios system uninstall --dry-run
sudo ./nvbios system uninstall
```

El comando es nuevo y por ahora solo se ha probado en sistemas sintéticos. Ejecuta primero `--dry-run` y, si algo de
su salida no se ve bien, abre un issue con esa salida antes de ejecutarlo de verdad.

`--dry-run` muestra lo que se quitaría y no cambia nada. La desinstalación funciona en todas las distribuciones y
configuraciones de arranque que soporta esta herramienta, y no necesita la GPU ni un driver NVIDIA funcionando, así que
también sirve después de quitar o cambiar el driver. En orden:

1. Quita los hooks de paquetes, del kernel y de systemd, para que nada vuelva a compilar el override.
2. Con GRUB, deja como predeterminada una entrada normal, prefiriendo kernels que conserven un driver NVIDIA: en Fedora
   la del kernel del override, en los demás la del kernel más nuevo (la primera entrada del menú, que sigue a los
   kernels posteriores). Con systemd-boot, borra la entrada predeterminada del override. Una predeterminada que elegiste
   tú, como otro sistema, se mantiene.
3. Quita las entradas de arranque con override y sus imágenes.
4. Quita los módulos que compiló, ejecuta `depmod` y reconstruye el initramfs normal de un kernel si los contiene. Una
   UKI normal que los contenga queda para la herramienta que la creó, salvo que sea mkinitcpio: la desinstalación indica
   el comando (por ejemplo `kernel-install add KERNEL /usr/lib/modules/KERNEL/vmlinuz`) y termina al ejecutarla de
   nuevo.
5. Quita los archivos VBIOS que le entregó al driver, su estado (`/etc/nvidia-vbios/lifecycle.json` y
   `/var/lib/nvidia-vbios`) y, al final, el propio `nvbios`.

En sistemas con GRUB distintos de Fedora, `GRUB_DEFAULT=saved` queda en `/etc/default/grub`. Si lo pusiste solo para
el loader, vuelve a `GRUB_DEFAULT=0` y ejecuta `sudo update-grub` (o `sudo grub-mkconfig -o /boot/grub/grub.cfg`) y
`sudo grub-set-default 0`.

Solo borra archivos propios del loader; lo demás que encuentre lo deja en su lugar y lo lista en `kept`. En una
partición de arranque o EFI compartida con otro sistema que también usa el loader, se conservan además las entradas e
imágenes de ese sistema. También borra los payloads inscritos en `/var/lib/nvidia-vbios/roms`, así que copia esa
carpeta antes si los necesitas. No toca tus claves de firma ni tu clave de Secure Boot (MOK). Si se detiene a medio
camino, indica por qué y conserva lo que necesita para terminar: corrígelo y ejecútala de nuevo. Ejecutarla dos veces
no hace daño. Reinicia al terminar, antes de suspender el equipo o usar CUDA.

Los módulos que compila esta herramienta pueden ser los **únicos** módulos NVIDIA de un kernel, por ejemplo de un
kernel instalado después del driver `.run`. En ese caso la desinstalación se detiene antes de cambiar nada e indica ese
kernel. Instala el módulo propio del driver para ese kernel y vuelve a ejecutarla:

- Driver `.run`: `sudo sh NVIDIA-Linux-x86_64-VERSION.run --kernel-module-only --kernel-name=KERNEL`, con la versión
  del driver instalado.
- Driver de un gestor de paquetes: reinstala el paquete de su módulo, o recompila el módulo con
  `sudo akmods --force --kernels KERNEL`. DKMS puede negarse a instalar sobre el módulo del loader: usa
  `sudo dkms install --force NOMBRE/VERSION -k KERNEL`, con el nombre y la versión que lista `dkms status`, o ejecuta
  la desinstalación con `--allow-missing-module` y luego `sudo dkms autoinstall -k KERNEL`.

`--allow-missing-module` los quita igual; ese kernel arranca entonces sin el driver NVIDIA hasta que instales uno.

### Si el equipo ya no arranca

- GRUB: abre el menú de arranque (pulsa Esc o mantén Shift mientras el equipo arranca), elige la entrada normal (sin
  "VBIOS override" en el nombre), pulsa `e`, agrega `module_blacklist=nvidia,nvidia_drm,nvidia_modeset,nvidia_uvm,nvidia_peermem`
  al final de la línea `linux` y arranca con Ctrl+X o F10. Con systemd-boot, elige la entrada normal, pulsa `e`,
  agrega el mismo texto y pulsa Enter. NVIDIA queda desactivado solo en ese arranque. Luego ejecuta la desinstalación
  desde un clon.
- También sirve el modo de recuperación: primero ejecuta `mount -o remount,rw /` y, si `/boot` o la partición EFI
  están separadas, `mount -a`. El clon ya debe estar en el equipo, o activa la red en el menú de recuperación para
  descargarlo.
- Desde un USB live (la única forma con una UKI firmada, cuya línea de comandos no se puede editar): monta el sistema
  instalado en `/mnt`, con `/boot` y la partición EFI en sus lugares habituales debajo, copia este repositorio (un clon
  o el ZIP de GitHub descomprimido) en `/mnt/opt/vix-loader` y ejecuta:

  ```sh
  for d in dev proc sys run; do sudo mount --rbind /$d /mnt/$d; done
  sudo chroot /mnt /usr/bin/python3 /opt/vix-loader/nvbios system uninstall
  ```

### Desinstalación manual

Solo si el comando no puede ejecutarse. Como root:

1. `systemctl disable --now nvidia-vbios-reconcile.path nvidia-vbios-reconcile.timer` (en un chroot, sin `--now`).
   Borra los que existan de estos archivos y luego ejecuta `systemctl daemon-reload`:
   `/usr/lib/systemd/system/nvidia-vbios-reconcile.{service,path,timer}`,
   `/usr/lib/kernel/install.d/99-nvidia-vbios.install`, `/etc/kernel/postinst.d/zz-nvidia-vbios`,
   `/etc/kernel/postrm.d/zz-nvidia-vbios`, `/etc/apt/apt.conf.d/99-nvidia-vbios`,
   `/etc/pacman.d/hooks/99-nvidia-vbios.hook`, `/etc/dnf/libdnf5-plugins/actions.d/nvidia-vbios.actions` y
   `/etc/dnf/plugins/post-transaction-actions.d/nvidia-vbios.action`.
2. Deja una entrada normal como predeterminada: `grub2-set-default 0` (Fedora), `grub-set-default 0` (otros sistemas
   con GRUB) o `bootctl set-default ""` (systemd-boot).
3. Borra los archivos de arranque con override. En Fedora: `/boot/loader/entries/vbios-*.conf` y
   `/boot/initramfs-*-vbios-*.img`. En los demás: `/etc/grub.d/41_nvidia_vbios`, `/boot/grub/nvidia-vbios-entries` y,
   en `/boot` o en la partición EFI, la carpeta `nvidia-vbios` y los archivos `vbios-*` de `loader/entries` o
   `EFI/Linux` (si otro sistema del equipo también usa el loader, solo las carpetas y archivos `vbios-*` de los kernels
   de este sistema). Con GRUB, borra luego `/boot/grub/nvidia-vbios.cfg` y ejecuta `update-grub` (o
   `grub-mkconfig -o /boot/grub/grub.cfg`). Con un `grub.cfg` escrito a mano, no ejecutes ninguno de los dos: borra su
   línea `source $prefix/nvidia-vbios.cfg` y luego `/boot/grub/nvidia-vbios.cfg`.
4. Mueve cada `/usr/lib/modules/KERNEL/updates/vbios-override` a una carpeta de respaldo propia (por ejemplo
   `/var/backups/vbios-override-KERNEL`), y también `/usr/lib/modules/.vbios-*`. Ejecuta `depmod -a KERNEL` para cada
   kernel instalado y comprueba que `modinfo -k KERNEL -F filename nvidia` muestre un módulo (si no, ver arriba, o
   devuelve la carpeta de ese kernel a su lugar y ejecuta otra vez `depmod -a KERNEL`).
5. Reconstruye el initramfs normal: `dracut -f --kver KERNEL`, `update-initramfs -u -k all` o `mkinitcpio -P`.
6. Borra `/usr/lib/firmware/nvidia/*/vbios-override`, `/usr/local/bin/nvbios`, `/usr/libexec/nvidia-vbios`,
   `/usr/local/lib/nvidia-vbios-tools`, `/etc/nvidia-vbios` y `/var/lib/nvidia-vbios`. Antes saca cualquier clave que
   guardes en `/etc/nvidia-vbios` y copia `/var/lib/nvidia-vbios/roms` si quieres conservar los payloads. Reinicia,
   comprueba que `nvidia-smi` funcione y luego borra los respaldos de los módulos.

## Tests

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
```

Los tests usan solo archivos sintéticos; nunca tocan una GPU, `/boot` ni el sistema instalado.

## Licencia

Copyright (C) 2026 panchovix. Licencia Pública General de GNU v3.0 o posterior (`GPL-3.0-or-later`), ver
[LICENSE](LICENSE): puedes usarlo, estudiarlo, modificarlo y compartirlo, y las versiones modificadas que
compartas deben seguir bajo la misma licencia.

Los parches del módulo del kernel (`patches/*.patch`) y `src/nvidia_vbios/driver/_payload.py` derivan de los
módulos abiertos del kernel de NVIDIA y siguen bajo la licencia MIT, para que un módulo parchado se pueda
compilar y compartir junto al kernel de Linux (GPLv2). Ver [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Las
versiones anteriores se publicaron bajo la licencia MIT.
