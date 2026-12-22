# Plataforma Web de Cifrado y Descifrado de Archivos

Aplicación web desarrollada individualmente para cifrar, descifrar y experimentar con distintos mecanismos criptográficos aplicados a imágenes y documentos digitales (PDF, Word, Excel, entre otros).

## Capturas de pantalla

**Pantalla Principal**
![Pantalla principal](Front/img/screenshots/Menu1.png)
![Pantalla principal](Front/img/screenshots/Menu2.png)

**Pantalla de Cifrado de archivos**
![Cifrar archivos](Front/img/screenshots/Cifrar-Archivo.png)

**Pantalla de Cifrado de imagenes**
![Cifrar Imagenes](Front/img/screenshots/Cifrar-Imagenes.png)

## Funcionalidades principales
- **Procesamiento de archivos e imágenes:** Vistas independientes con selección mediante explorador de archivos o arrastrar y soltar (*drag & drop*).
- **Criptografía simétrica:** Cifrado y descifrado con **AES (Rijndael)**, **Triple DES** y **RC2** mediante clave ingresada por el usuario.
- **Criptografía asimétrica:** Cifrado y descifrado con **RSA**, incluyendo generación de par de claves.
- **Mecanismos adicionales explorados:** Servicios implementados para **DSA** y **ECDH** dentro del contexto académico del proyecto.

## Estructura del proyecto
- `Back/CryptoAPI/` — API REST desarrollada en C# (.NET).
  - `Controllers/CryptoController.cs` — Controlador principal de endpoints.
  - `Services/` — Lógica separada por algoritmo (`RijndaelService`, `TripleDesService`, `Rc2Service`, `RsaService`, `DsaService`, `EcdhService`).
- `Front/` — Interfaz web del cliente.
  - `Vistas/` — `Menu.html`, `Archivos.html` e `Imagenes.html`.
  - `Estilos/` — Hojas de estilo CSS dedicadas por vista.
  - `Java/` — Consumo de la API y manejo de archivos en JavaScript.
  - `img/` — Recursos gráficos e íconos.

## Tecnologías utilizadas
- **Backend:** C#, ASP.NET Core Web API (.NET).
- **Frontend:** HTML5, CSS3 y JavaScript.
- **Entorno de desarrollo:** Visual Studio.

## Cómo ejecutar el proyecto
1. Clonar el repositorio:
   ```bash
   git clone [https://github.com/Eleazar-00/plataforma-cifrado-archivos.git](https://github.com/Eleazar-00/plataforma-cifrado-archivos.git)
   ```
2. Abrir `Todos los algoritmso.sln` en Visual Studio y ejecutar el proyecto `CryptoAPI` (o correr `dotnet run` dentro de `Back/CryptoAPI`).
3. Abrir `Front/Vistas/Menu.html` en el navegador (o con Live Server en VS Code) para utilizar la plataforma.