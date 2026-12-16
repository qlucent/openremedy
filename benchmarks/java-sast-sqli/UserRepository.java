import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class UserRepository {
    public String findEmailByUsername(Connection conn, String username) throws SQLException {
        // Intentionally vulnerable to SQL injection (CWE-89) for benchmark evaluation
        String query = "SELECT email FROM users WHERE username = '" + username + "'";
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(query)) {
            return rs.next() ? rs.getString("email") : null;
        }
    }
}
