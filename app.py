from flask import Flask, request, jsonify
import jwt
import datetime
import pymysql
from flask_cors import CORS
from functools import wraps  # 新增：用于登录验证装饰器

app = Flask(__name__)

# 跨域配置（你原来的，不动）
CORS(
    app,
    resources={r"/*": {"origins": "*"}},
    supports_credentials=True,
    allow_headers=["*"],
    methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"]
)

# 允许预检请求
@app.before_request
def handle_options():
    if request.method == "OPTIONS":
        return jsonify({}), 200

app.config['SECRET_KEY'] = 'your-secret-key-123456'
app.config['DEBUG'] = True

# ==============================================
# ✅ 新增：登录验证装饰器（实现登录过期/失效）
# ==============================================
def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        # 获取前端传过来的 token
        token = request.headers.get('Authorization')
        
        if not token:
            return jsonify({'code': 401, 'message': '未登录，请先登录！'}), 401

        # 处理 Bearer 格式
        if token.startswith('Bearer '):
            token = token.split(' ')[1]

        try:
            # 验证 token 是否过期、是否有效
            payload = jwt.decode(
                token,
                app.config['SECRET_KEY'],
                algorithms=['HS256']
            )
        except jwt.ExpiredSignatureError:
            # 🔥 核心：token 过期 → 强制失效登录状态
            return jsonify({'code': 401, 'message': '登录已过期，请重新登录！'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'code': 401, 'message': '登录无效，请重新登录！'}), 401

        return func(*args, **kwargs)
    return wrapper

# 数据库连接（不动）
def get_db_connection():
    try:
        conn = pymysql.connect(
            host='localhost',
            user='root',
            password='dxp213520.',
            database='auth_system',
            port=3306,
            cursorclass=pymysql.cursors.DictCursor
        )
        return conn
    except Exception as e:
        print("数据库连接失败:", str(e))
        return None

# 登录接口（你原来的，不动，自带1小时过期）
@app.route('/login', methods=['POST'])
def login():
    try:
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')

        if not username or not password:
            return jsonify({'code': 400, 'message': '请输入账号和密码！', 'token': None}), 400

        conn = get_db_connection()
        if not conn:
            return jsonify({'code': 500, 'message': '数据库连接失败', 'token': None}), 500

        cursor = conn.cursor()
        cursor.execute("SELECT password_hash FROM user_accounts WHERE username = %s", (username,))
        user = cursor.fetchone()

        cursor.close()
        conn.close()

        if not user:
            return jsonify({'code': 401, 'message': '账号不存在！', 'token': None}), 401

        stored_password = user['password_hash']
        if password != stored_password:
            return jsonify({'code': 401, 'message': '密码错误！', 'token': None}), 401

        # ✅ 自带 1 小时后自动失效
        token = jwt.encode(
            {'username': username, 'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=1)},
            app.config['SECRET_KEY'],
            algorithm='HS256'
        )

        return jsonify({'code': 200, 'message': '登录成功！', 'token': token}), 200

    except Exception as e:
        print("接口异常:", str(e))
        return jsonify({'code': 500, 'message': f'服务器错误: {str(e)}', 'token': None}), 500

# ==============================================
# ✅ 测试接口：需要登录才能访问（登录失效会自动拦截）
# ==============================================
@app.route('/checkLogin', methods=['GET'])
@login_required
def check_login():
    return jsonify({'code':200,'message':'登录有效'})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)