# Informe Técnico — ARP Man in the Middle Attack
**Nombre:** Reymond Marte  
**Matrícula:** 2025-0684  
**Asignatura:** Seguridad en Redes  
**Práctica:** P2 — ARP Man in the Middle  

---

Link de demostracion: https://youtu.be/FErTXb7woSc?si=N53WEK1EdmX0jRu9
## 1. Objetivo del Laboratorio

Demostrar cómo un atacante puede posicionarse como intermediario entre una víctima y su gateway mediante el envenenamiento de las tablas ARP (ARP Poisoning), interceptando todo el tráfico de red de la víctima sin que esta lo note, y documentar la contramedida correspondiente para mitigar el ataque.

---

## 2. Objetivo del Script

El script `arp_mitm.py` realiza un ataque de envenenamiento ARP para ejecutar un Man in the Middle entre la víctima y el gateway. Envía ARP Replies falsos de forma periódica a ambos hosts, asociando la MAC del atacante con sus respectivas IPs, de modo que todo el tráfico entre ellos pase por el atacante antes de llegar al destino real.

### 2.1 Parámetros del Script

| Flag | Parámetro | Descripción | Default |
|---|---|---|---|
| `-i` | Interfaz | Interfaz de red del atacante | Requerido |
| `-v` | IP Víctima | Dirección IP de la víctima | Requerido |
| `-g` | IP Gateway | Dirección IP del gateway | Requerido |
| `-d` | Delay | Segundos entre envenenamientos | 2 |

### 2.2 Requisitos

| Requisito | Detalle |
|---|---|
| Sistema operativo | Linux |
| Python | 3.x |
| Librería | Scapy: `pip install scapy` |
| Permisos | Root: `sudo` |
| IP Forwarding | `sudo sysctl -w net.ipv4.ip_forward=1` |
| Conectividad | Mismo dominio L2 que víctima y gateway |
| Entorno | Laboratorio controlado |

---

## 3. Funcionamiento del Script

### 3.1 Descripción por Función

**`get_mac(ip, iface)`**  
Envía un ARP Request en broadcast para obtener la MAC real de la IP indicada. Utiliza `srp()` para capturar la respuesta. Si el host no responde, el script termina con error.

**`poison_arp(target_ip, target_mac, spoof_ip, iface)`**  
Construye y envía un ARP Reply falso al target usando `op=2`, asociando la IP `spoof_ip` con la MAC del atacante. Este es el núcleo del envenenamiento.

**`restore_arp(target_ip, target_mac, real_ip, real_mac, iface)`**  
Restaura la tabla ARP correcta en el target enviando el ARP Reply legítimo. Se envía `count=5` veces para garantizar que la caché sea sobreescrita correctamente.

**`signal_handler(sig, frame)`**  
Captura `SIGINT` (Ctrl+C) y ejecuta la restauración de ambas tablas ARP antes de terminar, dejando la red en su estado original.

**`arp_mitm(iface, v_ip, g_ip, delay)`**  
Función principal. Obtiene las MACs reales de víctima y gateway, verifica IP Forwarding y ejecuta el loop de envenenamiento indefinidamente.

### 3.2 Ejecución

```bash
# Activar IP Forwarding
sudo sysctl -w net.ipv4.ip_forward=1

# Ejecutar el ataque
sudo python3 arp_mitm.py -i ens3 -v 192.6.84.15 -g 192.6.84.1 -d 2
```

---

## 4. Documentación de la Red

### 4.1 Topología

> Ver screenshot adjunto de la topología en PNetLab.
> ![[Pasted image 20260604220024.png]]

### 4.2 Direccionamiento IP

| Dispositivo | Interfaz | IP | Rol |
|---|---|---|---|
| Router | e0/0 | 192.6.84.1 | Gateway |
| Atacante | ens3 | 192.6.84.10 | Atacante |
| Víctima | eth0 | 192.6.84.15 | Víctima |
| VPCs | eth0 | DHCP | Hosts adicionales |
| SW1 | — | Solo L2 | Switch central |
| SW2 | — | Solo L2 | Switch STP |
| SW3 | — | Solo L2 | Switch STP |

### 4.3 Detalles de Red

| Parámetro | Valor |
|---|---|
| Red | 192.6.84.0/24 |
| Máscara | 255.255.255.0 |
| Gateway | 192.6.84.1 |
| VLAN | VLAN 1 (default) |
| Plataforma | PNetLab |

### 4.4 Requisitos de Red

- Atacante conectado al mismo switch que la víctima y el gateway (SW1)
- Sin DAI configurado previamente en el switch
- Red de laboratorio aislada

---

## 5. Demostración del Ataque

### 5.1 Verificación Inicial

Estado de la tabla ARP en la víctima antes del ataque:
```
Victima> show arp
```

### 5.2 Ejecución del Ataque

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo python3 arp_mitm.py -i ens3 -v 192.6.84.15 -g 192.6.84.1 -d 2
```

### 5.3 Verificación del Envenenamiento

Tabla ARP de la víctima con el ataque activo:
```
Victima> show arp

50:b7:58:00:07:00   192.6.84.10   expires in 95 seconds
50:b7:58:00:07:00   192.6.84.1    expires in 44 seconds
```

> Ambas IPs — la del atacante y la del gateway — comparten la misma MAC (`50:b7:58:00:07:00`), que corresponde al atacante. El envenenamiento es exitoso.

### 5.4 Captura de Tráfico Interceptado

```bash
sudo tcpdump -i ens3 -n host 192.6.84.15
```

```
192.6.84.15 > 192.6.84.1   ICMP echo request  seq 3
192.6.84.10 > 192.6.84.15  ICMP redirect      192.6.84.1
192.6.84.15 > 192.6.84.1   ICMP echo request  seq 3
```

> Cada paquete aparece duplicado — llega primero al atacante y luego es reenviado al gateway. Los mensajes ICMP Redirect son generados por el gateway al detectar rutas subóptimas.

### 5.5 Indicadores de Ataque

| Indicador | Descripción |
|---|---|
| MACs duplicadas en tabla ARP | Dos IPs distintas con la misma MAC |
| Paquetes ICMP duplicados | Cada `seq` aparece dos veces en tcpdump |
| ICMP Redirect messages | El gateway detecta rutas subóptimas |
| Latencia aumentada | El tráfico hace un salto extra por el atacante |

---

## 6. Contramedida — Dynamic ARP Inspection (DAI)

### 6.1 Descripción

Dynamic ARP Inspection (DAI) valida los paquetes ARP comparándolos contra una tabla de bindings construida por DHCP Snooping. Si un ARP Reply no coincide con los registros de la tabla, es descartado automáticamente por el switch antes de llegar al host destino.

### 6.2 Configuración en SW1

**DHCP Snooping — requerido por DAI:**
```cisco
SW1(config)# ip dhcp snooping
SW1(config)# ip dhcp snooping vlan 1
SW1(config)# no ip dhcp snooping information option
```

**Activar DAI:**
```cisco
SW1(config)# ip arp inspection vlan 1
```

**Puerto del Router como confiable:**
```cisco
SW1(config)# interface e0/0
SW1(config-if)# ip arp inspection trust
SW1(config-if)# ip dhcp snooping trust
SW1(config-if)# exit
```

**ARP ACL para IPs estáticas:**
```cisco
SW1(config)# arp access-list ARP_ESTATICOS
SW1(config-arp-nacl)# permit ip host 192.6.84.1 mac any
SW1(config-arp-nacl)# permit ip host 192.6.84.15 mac any
SW1(config-arp-nacl)# exit
SW1(config)# ip arp inspection filter ARP_ESTATICOS vlan 1
```

### 6.3 Verificación

```cisco
SW1# show ip arp inspection
SW1# show ip arp inspection statistics
SW1# show ip dhcp snooping binding
```

### 6.4 Resultado

El switch descarta los ARP Replies falsos en tiempo real:

```
%SW_DAI-4-DHCP_SNOOPING_DENY: 1 Invalid ARPs (Req) on Et0/1, vlan 1
0050.7966.6803/192.6.84.15/ffff.ffff.ffff/192.6.84.1
```

La tabla ARP de la víctima mantiene la MAC real del gateway. El ataque queda bloqueado completamente.

### 6.5 Contramedida Adicional — ARP Estático

Como medida complementaria a nivel de host individual:
```bash
sudo arp -s 192.6.84.1 <MAC_REAL_DEL_ROUTER>
```

---

## 7. Conclusión

El ataque ARP MitM explota la ausencia de autenticación en el protocolo ARP para envenenar las tablas de caché y posicionarse como intermediario en las comunicaciones. La contramedida más efectiva es DAI combinado con DHCP Snooping, validando automáticamente todos los paquetes ARP contra una tabla de bindings legítima y descartando cualquier intento de envenenamiento en tiempo real.

---

*Reymond Marte — 2025-0684*
