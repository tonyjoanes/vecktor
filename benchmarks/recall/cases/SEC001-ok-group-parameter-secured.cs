// rule: SEC001
// kind: safe
// note: CleanArchitecture-style group: RequireAuthorization() is called on the RouteGroupBuilder parameter earlier in the same method
// known-gap: yes
using Microsoft.AspNetCore.Builder;
public static class TodoLists
{
    public static void Map(RouteGroupBuilder groupBuilder)
    {
        groupBuilder.RequireAuthorization();
        groupBuilder.MapGet("/todos", () => "todos");
        groupBuilder.MapPost("/todos", () => "created");
    }
}
