// rule: SEC001
// kind: vulnerable
// note: minimal API endpoint with no RequireAuthorization/AllowAnonymous
using Microsoft.AspNetCore.Builder;
public static class Routes
{
    public static void Map(IEndpointRouteBuilder app)
    {
        app./*expect:SEC001*/MapPost("/admin/users/delete", () => "deleted");
    }
}
