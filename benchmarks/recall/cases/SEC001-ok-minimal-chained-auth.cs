// rule: SEC001
// kind: safe
// note: minimal API endpoints chained with RequireAuthorization / AllowAnonymous, or secured via a local group
using Microsoft.AspNetCore.Builder;
public static class Routes
{
    public static void Map(IEndpointRouteBuilder app)
    {
        app.MapGet("/me", () => "me").RequireAuthorization();
        app.MapPost("/login", () => "token").AllowAnonymous();
        var admin = app.MapGroup("/admin").RequireAuthorization();
        admin.MapDelete("/users/{id}", () => "deleted");
    }
}
