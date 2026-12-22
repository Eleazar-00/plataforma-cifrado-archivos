// menu principal 
const paneles = document.querySelectorAll('.panel');
const contenedor = document.getElementById('contenedor');
const btnCerrar = document.getElementById('btn-cerrar');
const flechaIzq = document.getElementById('flecha-izq');
const flechaDer = document.getElementById('flecha-der');

let indiceActivo = 0; // panel que se activa al iniciar

// Inicializar el estado de la página al abrir
actualizarEstado();

// A cada panel se le agrega un evento para cuando le den clic
paneles.forEach((panel, indice) => {
    panel.addEventListener('click', () => {
        // si el panel al que le diste clic no está activo
        if (!panel.classList.contains('activo')) {
            indiceActivo = indice;
            actualizarEstado(); // abre el panel
        }
    });
});

// Cierra el panel con el boton X
btnCerrar.addEventListener('click', (evento) => {
    evento.stopPropagation(); // evita que al dar clic en la X, se active el panel detrás
    quitarClasesActivo(); // cierra todo
    contenedor.classList.remove('con-activo'); // oculta flechas y la X
});

// Flecha para seguir al siguiente panel
flechaDer.addEventListener('click', (evento) => {
    evento.stopPropagation();
    indiceActivo++; // suma 1 para ir al siguiente panel

    // si está en el último panel, vuelve al primero
    if (indiceActivo >= paneles.length) {
        indiceActivo = 0;
    }
    actualizarEstado();
});

// Flecha para regresar al panel anterior
flechaIzq.addEventListener('click', (evento) => {
    evento.stopPropagation();
    indiceActivo--; // resta 1 para ir al panel anterior

    // si estamos en el primer panel y le damos atrás, vamos al último
    if (indiceActivo < 0) {
        indiceActivo = paneles.length - 1;
    }
    actualizarEstado();
});

// Navegación con teclado
document.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowRight') {
        indiceActivo = (indiceActivo + 1) % paneles.length;
        actualizarEstado();
    } else if (e.key === 'ArrowLeft') {
        indiceActivo = (indiceActivo - 1 + paneles.length) % paneles.length;
        actualizarEstado();
    } else if (e.key === 'Escape') {
        quitarClasesActivo();
        contenedor.classList.remove('con-activo');
    }
});

// Quita la clase "activo" de todos los paneles
function quitarClasesActivo() {
    paneles.forEach(panel => {
        panel.classList.remove('activo');
    });
}

// Función principal: cierra los demás y abre el seleccionado
function actualizarEstado() {
    quitarClasesActivo(); // limpia los paneles

    // Agrega la clase activo al panel seleccionado
    paneles[indiceActivo].classList.add('activo');

    // Esto hace que aparezcan las flechas y la X
    contenedor.classList.add('con-activo');
}
