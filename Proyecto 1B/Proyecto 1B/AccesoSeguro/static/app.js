// Pequeñas mejoras de interfaz (no contiene lógica de seguridad:
// todas las validaciones importantes se hacen en el servidor).
document.addEventListener("DOMContentLoaded", () => {
  // Mostrar / ocultar contraseña
  document.querySelectorAll("[data-ojo]").forEach((boton) => {
    boton.addEventListener("click", () => {
      const input = boton.parentElement.querySelector("input");
      const oculto = input.type === "password";
      input.type = oculto ? "text" : "password";
      boton.textContent = oculto ? "Ocultar" : "Ver";
    });
  });

  // Barra de fortaleza de la contraseña
  document.querySelectorAll("[data-fuerza]").forEach((input) => {
    const barra = input.closest(".campo").querySelector(".fuerza-barra");
    input.addEventListener("input", () => {
      const v = input.value;
      const puntos = [v.length >= 8, /[A-Z]/.test(v), /[a-z]/.test(v), /\d/.test(v), /[^A-Za-z0-9]/.test(v)]
        .filter(Boolean).length;
      const colores = ["#d6336c", "#d6336c", "#f08c00", "#f08c00", "#74b816", "#0f9f6e"];
      barra.style.width = (puntos / 5) * 100 + "%";
      barra.style.background = colores[puntos];
    });
  });

  // Confirmación antes de eliminar
  document.querySelectorAll("form[data-confirmar]").forEach((form) => {
    form.addEventListener("submit", (e) => {
      if (!window.confirm(form.dataset.confirmar)) e.preventDefault();
    });
  });

  // Los mensajes de éxito desaparecen solos
  document.querySelectorAll(".alerta-exito").forEach((a) => {
    setTimeout(() => { a.style.opacity = "0"; setTimeout(() => a.remove(), 400); }, 4000);
  });
});
