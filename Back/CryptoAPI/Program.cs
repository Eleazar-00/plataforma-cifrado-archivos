var builder = WebApplication.CreateBuilder(args);

// Configurar servicios
builder.Services.AddControllers();
builder.Services.AddOpenApi();

// Habilitar CORS para que el frontend pueda comunicarse con la API
builder.Services.AddCors(options =>
{
    options.AddPolicy("AllowFrontend", policy =>
    {
        policy.AllowAnyOrigin()
              .AllowAnyMethod()
              .AllowAnyHeader()
              .WithExposedHeaders("Content-Disposition");
    });
});

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

// Usar CORS
app.UseCors("AllowFrontend");

app.UseAuthorization();
app.MapControllers();

// Usar puerto 5299
app.Run("http://0.0.0.0:5299");
