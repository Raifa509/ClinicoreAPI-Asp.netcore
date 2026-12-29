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

        // 1. Create roles if they don't exist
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
        var firstName = configuration["InitialAdmin:FirstName"];
        var lastName = configuration["InitialAdmin:LastName"];
        var password = configuration["InitialAdmin:Password"];

        if (string.IsNullOrWhiteSpace(username) ||
            string.IsNullOrWhiteSpace(firstName) ||
            string.IsNullOrWhiteSpace(lastName) ||
            string.IsNullOrWhiteSpace(password))
        {
            throw new InvalidOperationException(
                "Initial Admin configuration is missing.");
        }

        // 3. Find existing Admin
        var admin = await userManager.FindByNameAsync(username);

        if (admin == null)
        {
            // Create new Admin
            admin = new AppUser
            {
                UserName = username,
                FirstName = firstName,
                LastName = lastName,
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
        else
        {
            // Update existing Admin details
            bool changed = false;

            if (admin.FirstName != firstName)
            {
                admin.FirstName = firstName;
                changed = true;
            }

            if (admin.LastName != lastName)
            {
                admin.LastName = lastName;
                changed = true;
            }

            if (changed)
            {
                var updateResult =
                    await userManager.UpdateAsync(admin);

                if (!updateResult.Succeeded)
                {
                    throw new Exception(
                        string.Join(", ",
                            updateResult.Errors.Select(e => e.Description)));
                }
            }
        }

        // 4. Assign Admin role if missing
        if (!await userManager.IsInRoleAsync(
            admin, UserRoles.Admin))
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
