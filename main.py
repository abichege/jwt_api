from flask import Flask,jsonify,request
from flask_jwt_extended import JWTManager, jwt_required,create_access_token,get_jwt_identity,get_jwt
from sqlalchemy.orm import DeclarativeBase,Mapped,mapped_column,sessionmaker
from flask_bcrypt import Bcrypt,generate_password_hash,check_password_hash
from sqlalchemy import create_engine


app=Flask(__name__)

bcrypt=Bcrypt(app)
jwt=JWTManager(app)


# db configuration
app.config['SQLALCHEMY_DATABASE_URI']='postgresql+psycopg2://postgres:blossomabigael@localhost:5432/jwt'
app.config['SQLALCHEMY_TRACK_MODIFICATION']=False

app.config['JWT_SECRET_KEY'] = 'mysecret'

class Base(DeclarativeBase):
    pass

engine=create_engine(app.config['SQLALCHEMY_DATABASE_URI'])
session=sessionmaker(bind=engine)
db_session=session()

class User(Base):
    __tablename__='users'
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(unique=True,nullable=False)
    password:Mapped[str] = mapped_column(nullable=False)
    role:Mapped[str] = mapped_column(default='user',nullable=False)

Base.metadata.create_all(engine)

@app.route('/register',methods=['POST'])
def register():
    # get user information
    data=request.get_json()
    username=data.get('username')
    password=data.get('password')
    role=data.get('role')
    # check fields
    if not username or not password:
        return jsonify({'msg':'Fields are empty'})
    # check if user exists
    existing_user=db_session.query(User).filter_by(username=username).first()
    if existing_user:
        return jsonify({'msg':'User already exists'})
    
    hash_pass=bcrypt.generate_password_hash(password).decode("utf-8")
    # create new user
    new_user=User(username=username,password=hash_pass,role=role)
    db_session.add(new_user)
    db_session.commit()

    return jsonify({'msg':'User registered successfully'})



    

@app.route('/login', methods=['POST'])
def login():
    data=request.get_json()
    username = data.get('username')
    password = data.get('password')
    if not username or not password:
        return jsonify({'msg': 'username and pass required'})
    
    user=db_session.query(User).filter_by(username=username).first()    
    if not user:
        return jsonify({'msg': 'User does not exist register'})
    
    check_pass=bcrypt.check_password_hash(user.password,password)
    if not check_pass :
        return jsonify({'msg': 'wrong password or username'})
    
    

    # create jwt token username & role
    access_token=create_access_token(identity=username,additional_claims={'role': user.role})
    return jsonify({'msg': 'User login successfully','token':access_token})

@app.route('/sales',methods=['GET'])
@jwt_required()
def sales():
    return jsonify({'msg': 'my sales'})

@app.route('/admins',methods=['GET'])
@jwt_required()
def admin():
    claims=get_jwt()
    role=claims.get('role')
    username=get_jwt_identity()
    if role != 'admin':
        return jsonify({'msg': 'admin access required'}),403

    return jsonify({'msg': f'hello {username} welcome admin'})

app.run(debug=True)