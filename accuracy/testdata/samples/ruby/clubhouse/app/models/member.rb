# frozen_string_literal: true

require "active_record"
require "bcrypt"
require "digest/sha1"

# A member of one of the sports clubs.
class Member < ActiveRecord::Base
  belongs_to :club
  has_many :bookings, dependent: :destroy

  has_secure_password validations: false
  encrypts :iban, :health_notes

  normalizes :email, with: ->(email) { email.strip.downcase }
  validates :email, presence: true, uniqueness: { scope: :club_id }
  validates :password, length: { minimum: 10 }, allow_nil: true

  scope :active, -> { where(left_on: nil) }

  def self.sign_in(club, email, password)
    member = active.find_by(club: club, email: email)
    return if member.nil?
    return member.move_old_password(password) if member.old_password

    member.authenticate(password) || nil
  end

  # Clubs that joined before 2019 brought their own password column.
  def move_old_password(password)
    return unless old_password == Digest::SHA1.hexdigest("#{club.code}--#{password}--")

    update!(password_digest: BCrypt::Password.create(password, cost: 13), old_password: nil)
    self
  end

  def display_name
    nickname.presence || [first_name, last_name].compact.join(" ")
  end
end
