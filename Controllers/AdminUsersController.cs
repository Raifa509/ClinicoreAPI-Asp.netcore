using ClinicoreApi.DTOs.Admin;
using ClinicoreApi.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[ApiController]
[Route("api/admin/users")]
[Authorize(Roles =UserRoles.Admin)]
public class AdminUsersController : ControllerBase
{
    private readonly UserManager<AppUser> _userManager;
    public AdminUsersController(UserManager<AppUser> userManager)
    {
        _userManager=userManager;
    }

    // receive the data
    [HttpPost]
    public async Task<IActionResult> CreateUser(CreateUserDto request)
    {
        // if username already exist
        var exisitingUser=await _userManager.FindByNameAsync(request.UserName);
        if(exisitingUser !=null)
        {
            return BadRequest(new { message = "Username already exists."});
        }

        // allow creation of doctor and receptionist
        if(request.Role != UserRoles.Doctor && request.Role != UserRoles.Receptionist)
        {
            return BadRequest(new {message = "Invalid Role."});
        }

        // create object for the Appuser class
        var user=new AppUser
        {
          FullName=request.FullName.Trim(),
          UserName=request.UserName.Trim(),
          IsActive=true,
          MustChangePassword=true,
          CreatedAt=DateTime.UtcNow  
        };

        // create the user in db
        var result=await _userManager.CreateAsync(
          user,
          request.TemporaryPassword  
        );
        
        if(!result.Succeeded)
        {
            return BadRequest(new
            {
                message="User creation failed",
                errors=result.Errors.Select(e=>e.Description)
            });
        }

        // assign the role
        var roleResult=await _userManager.AddToRoleAsync(
            user,
            request.Role
        );

        if (!roleResult.Succeeded)
        {
            await _userManager.DeleteAsync(user);
            return BadRequest(new {message = "Role assignement failed"});
        }

        // return success
        return Ok(new
        {
            message = "User created successfully"
        });
    }
    

    [HttpGet]
    public async Task<IActionResult> GetAllUsers()
    {
        // get all users from db
        var users=await _userManager.Users.ToListAsync();

        // empty list to store the response we need to send frontend
        var usersList=new List<UserResponseDto>();

        foreach(var user in users)
        {
            // get users role
            var roles=await _userManager.GetRolesAsync(user);
              var role = roles.FirstOrDefault() ?? string.Empty;

            // add to list
            usersList.Add(new UserResponseDto
            {
               Id= user.Id,
               FullName=user.FullName,
               UserName=user.UserName ?? string.Empty,
               Role=role,
               IsActive=user.IsActive,
               CreatedAt=user.CreatedAt,
               LastLoginAt=user.LastLoginAt

            });
        }
        return Ok(usersList);
    }
}