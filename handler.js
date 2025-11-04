const AWS = require('aws-sdk');
const cognito = new AWS.CognitoIdentityServiceProvider();

exports.handler = async (event) => {
    console.log('Event:', JSON.stringify(event, null, 2));
    
    const headers = {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Amz-Date, X-Api-Key, X-Amz-Security-Token'
    };

    try {
        // Manejar preflight OPTIONS
        if (event.httpMethod === 'OPTIONS') {
            return {
                statusCode: 200,
                headers: headers,
                body: ''
            };
        }

        const body = event.body ? JSON.parse(event.body) : {};
        
        // Endpoint: Registrar usuario
        if (event.httpMethod === 'POST' && event.resource === '/auth/register') {
            const { username, password, email, displayName } = body;
            
            // Validaciones
            if (!username || !password || !email) {
                return {
                    statusCode: 400,
                    headers: headers,
                    body: JSON.stringify({ error: 'Username, password y email son requeridos' })
                };
            }

            const params = {
                ClientId: process.env.COGNITO_CLIENT_ID,
                Username: username,
                Password: password,
                UserAttributes: [
                    { Name: 'email', Value: email },
                    { Name: 'name', Value: displayName || username },
                    { Name: 'email_verified', Value: 'true' }
                ]
            };

            try {
                const result = await cognito.signUp(params).promise();
                console.log('Registro exitoso:', result);
                
                return {
                    statusCode: 200,
                    headers: headers,
                    body: JSON.stringify({
                        message: 'Usuario registrado exitosamente',
                        userSub: result.UserSub
                    })
                };
            } catch (error) {
                console.error('Error en registro:', error);
                return {
                    statusCode: 400,
                    headers: headers,
                    body: JSON.stringify({ 
                        error: `Error en registro: ${error.message}` 
                    })
                };
            }
        }

        // Endpoint: Login
        if (event.httpMethod === 'POST' && event.resource === '/auth/login') {
            const { username, password } = body;
            
            if (!username || !password) {
                return {
                    statusCode: 400,
                    headers: headers,
                    body: JSON.stringify({ error: 'Username y password son requeridos' })
                };
            }

            const params = {
                AuthFlow: 'USER_PASSWORD_AUTH',
                ClientId: process.env.COGNITO_CLIENT_ID,
                AuthParameters: {
                    USERNAME: username,
                    PASSWORD: password
                }
            };

            try {
                const result = await cognito.initiateAuth(params).promise();
                console.log('Login exitoso');
                
                return {
                    statusCode: 200,
                    headers: headers,
                    body: JSON.stringify({
                        token: result.AuthenticationResult.IdToken,
                        accessToken: result.AuthenticationResult.AccessToken,
                        refreshToken: result.AuthenticationResult.RefreshToken,
                        expiresIn: result.AuthenticationResult.ExpiresIn
                    })
                };
            } catch (error) {
                console.error('Error en login:', error);
                return {
                    statusCode: 401,
                    headers: headers,
                    body: JSON.stringify({ 
                        error: 'Credenciales inválidas: ' + error.message 
                    })
                };
            }
        }

        return {
            statusCode: 404,
            headers: headers,
            body: JSON.stringify({ error: 'Endpoint no encontrado' })
        };
        
    } catch (error) {
        console.error('Error general:', error);
        return {
            statusCode: 500,
            headers: headers,
            body: JSON.stringify({ error: 'Error interno del servidor: ' + error.message })
        };
    }
};