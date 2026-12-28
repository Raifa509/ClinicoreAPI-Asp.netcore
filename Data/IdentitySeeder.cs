
using ClinicoreApi.Models;
using Microsoft.AspNetCore.Identity;

namespace ClinicoreApi.Data;

public static class IdentitySeeder
{
    public static async Task SeedAsync(
        IServiceProvider services,
        IConfiguration configuration)
    {
        var roleManager =
            services.GetRequiredService<RoleManager<IdentityRole>>();

        var userManager =
            services.GetRequiredService<UserManager<AppUser>>();
        string[] roles =
        {
            UserRoles.Admin,
            UserRoles.Doctor,
            UserRoles.Receptionist
        };

        foreach (var role in roles)
        {
            if (!await roleManager.RoleExistsAsync(role))
            {
                var result = await roleManager.CreateAsync(
                    new IdentityRole(role));

                if (!result.Succeeded)
                {
                    throw new Exception(
                        string.Join(", ",
                            result.Errors.Select(e => e.Description)));
                }
            }
        }

        // 2. Read initial Admin details
        var username = configuration["InitialAdmin:UserName"];
        var fullName = configuration["InitialAdmin:FullName"];
        var password = configuration["InitialAdmin:Password"];

        if (string.IsNullOrWhiteSpace(username) ||
            string.IsNullOrWhiteSpace(fullName) ||
            string.IsNullOrWhiteSpace(password))
        {
            throw new InvalidOperationException(
                "Initial Admin configuration is missing.");
        }

        // 3. Check whether Admin already exists
        var admin = await userManager.FindByNameAsync(username);

        if (admin == null)
        {
            admin = new AppUser
            {
                UserName = username,
                FullName = fullName,
                IsActive = true,
                MustChangePassword = false,
                CreatedAt = DateTime.UtcNow
            };

            var result = await userManager.CreateAsync(
                admin, password);

            if (!result.Succeeded)
            {
                throw new Exception(
                    string.Join(", ",
                        result.Errors.Select(e => e.Description)));
            }
        }

        // 4. Assign Admin role if missing
        if (!await userManager.IsInRoleAsync(admin, UserRoles.Admin))
        {
            var result = await userManager.AddToRoleAsync(
                admin, UserRoles.Admin);

            if (!result.Succeeded)
            {
                throw new Exception(
                    string.Join(", ",
                        result.Errors.Select(e => e.Description)));
            }
        }
    }
}
